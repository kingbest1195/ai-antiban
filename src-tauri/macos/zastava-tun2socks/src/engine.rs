use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::{Duration, Instant};

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, Ipv4Address, Ipv6Address};
use tokio::sync::{mpsc, watch, Notify};
use tokio::time::sleep;

use crate::device::TunDevice;
use crate::packet::{parse_tcp_syn, parse_udp_packet};
use crate::tcp::{accept_syn_if_new, smol_now, StackShared, SynDisposition};
use crate::udp::UdpManager;
use crate::WriteSink;

fn build_interface(device: &mut TunDevice, now: SmolInstant) -> Interface {
    let config = Config::new(HardwareAddress::Ip);
    let mut iface = Interface::new(config, device, now);
    iface.set_any_ip(true);
    iface.routes_mut().update(|routes| {
        let _ = routes.push(smoltcp::iface::Route::new_ipv4_gateway(Ipv4Address::new(
            198, 18, 0, 1,
        )));
        let _ = routes.push(smoltcp::iface::Route::new_ipv6_gateway(Ipv6Address::new(
            0xfe80, 0, 0, 0, 0, 0, 0, 1,
        )));
    });
    iface
}

pub async fn run_engine(
    mixed_port: u16,
    dns_port: u16,
    mtu: usize,
    write_sink: WriteSink,
    mut packet_rx: mpsc::Receiver<Vec<u8>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let start_instant = Instant::now();

    let mut device = TunDevice::new(mtu);
    let effective_mtu = device.mtu();
    let iface = build_interface(&mut device, smol_now(start_instant));
    let shared = Rc::new(RefCell::new(StackShared {
        iface,
        device,
        sockets: SocketSet::new(Vec::new()),
        active_tcp: HashMap::new(),
        pending_tcp: HashSet::new(),
        stack_notify: Rc::new(Notify::new()),
    }));

    let mut udp_manager = UdpManager::new(mixed_port, dns_port, effective_mtu, write_sink.clone());
    let stack_notify = Rc::clone(&shared.borrow().stack_notify);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        // Poll smoltcp and drain any emitted L3 packets outside the RefCell borrow.
        let delay = poll_and_send(&shared, start_instant, &write_sink)
            .unwrap_or(Duration::from_millis(250));

        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            maybe_pkt = packet_rx.recv() => {
                let Some(first_pkt) = maybe_pkt else {
                    break;
                };
                process_incoming_packet(
                    &shared,
                    &mut udp_manager,
                    mixed_port,
                    dns_port,
                    start_instant,
                    &write_sink,
                    first_pkt,
                );
                for _ in 0..63 {
                    match packet_rx.try_recv() {
                        Ok(pkt) => process_incoming_packet(
                            &shared,
                            &mut udp_manager,
                            mixed_port,
                            dns_port,
                            start_instant,
                            &write_sink,
                            pkt,
                        ),
                        Err(_) => break,
                    }
                }
            }
            () = stack_notify.notified() => {}
            () = sleep(delay) => {}
        }
    }

    // Abort remaining smoltcp sockets on clean shutdown.
    let mut st = shared.borrow_mut();
    let handles: Vec<_> = st.active_tcp.values().copied().collect();
    for handle in handles {
        st.sockets
            .get_mut::<smoltcp::socket::tcp::Socket>(handle)
            .abort();
    }
    st.active_tcp.clear();
    st.pending_tcp.clear();
}

fn poll_and_send(
    shared: &Rc<RefCell<StackShared>>,
    start_instant: Instant,
    write_sink: &WriteSink,
) -> Option<Duration> {
    let (tx_packets, poll_delay) = {
        let mut st = shared.borrow_mut();
        let now = smol_now(start_instant);
        let StackShared {
            iface,
            device,
            sockets,
            ..
        } = &mut *st;
        let _ = iface.poll(now, device, sockets);
        let tx = device.drain_tx();
        let delay = iface
            .poll_delay(now, sockets)
            .map(|d| Duration::from_micros(d.total_micros()));
        st.reap_closed_sockets();
        (tx, delay)
    };

    for pkt in tx_packets {
        write_sink.send(&pkt);
    }

    poll_delay
}

fn process_incoming_packet(
    shared: &Rc<RefCell<StackShared>>,
    udp_manager: &mut UdpManager,
    mixed_port: u16,
    dns_port: u16,
    start_instant: Instant,
    write_sink: &WriteSink,
    pkt: Vec<u8>,
) {
    if let Some(udp) = parse_udp_packet(&pkt) {
        udp_manager.handle_packet(udp);
        return;
    }

    if let Some(tuple) = parse_tcp_syn(&pkt) {
        match accept_syn_if_new(
            shared,
            tuple,
            pkt,
            mixed_port,
            dns_port,
            start_instant,
            write_sink.clone(),
        ) {
            SynDisposition::Consumed => return,
            SynDisposition::ExistingActive(syn_pkt) => {
                shared.borrow_mut().device.enqueue_rx(syn_pkt);
                // Flush immediately so a retransmitted SYN is never batched with other SYNs.
                let _ = poll_and_send(shared, start_instant, write_sink);
                return;
            }
        }
    }

    shared.borrow_mut().device.enqueue_rx(pkt);
}
