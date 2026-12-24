#ifndef ZASTAVA_TUN2SOCKS_H
#define ZASTAVA_TUN2SOCKS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*ZastavaTunWriteCallback)(void* user_ctx, const uint8_t* data, size_t len, int32_t family);

void* zastava_tun_start(
    uint16_t mixed_port,
    uint16_t dns_port,
    uint16_t mtu,
    ZastavaTunWriteCallback write_cb,
    void* user_ctx
);

void zastava_tun_push_packet(
    void* handle,
    const uint8_t* data,
    size_t len,
    int32_t family
);

/* Must NOT be called from inside write_cb (would self-join the engine thread). */
void zastava_tun_stop(void* handle);

#ifdef __cplusplus
}
#endif

#endif /* ZASTAVA_TUN2SOCKS_H */
