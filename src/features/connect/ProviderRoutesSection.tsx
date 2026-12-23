import { useEffect, useState } from "react";
import type { ProviderId, RouteView, RoutesSnapshot } from "../../types";
import { DIRECT_ROUTE_ID } from "../../utils/api";
import { Banner, Card, Collapse, Icon, Select } from "../../ui";
import { cx } from "../../ui/cx";
import { connect as copy } from "../../shared/copy/ru";
import { useExplainProps } from "../shell-v4/ShellV4Layout";
import {
  formatCountryWithCode,
  formatRouteOptionLabel,
  isCountryBlockedForProvider,
} from "../../shared/lib/country";
import { formatRouteIdentifier, resolveRouteCountry } from "../../shared/lib/routeDisplay";
import { resolveProviderExitCountry } from "./ConnectScreen";

const PROVIDERS: { id: ProviderId; name: string }[] = [
  { id: "anthropic", name: copy.routes.services.anthropic },
  { id: "openai", name: copy.routes.services.openai },
  { id: "gemini", name: copy.routes.services.gemini },
  { id: "antigravity", name: copy.routes.services.antigravity },
];

interface ProviderRoutesSectionProps {
  snapshot: RoutesSnapshot | null;
  routes: RouteView[];
  currentCountry: string;
  hideIpMode: boolean;
  onBindProvider: (provider: ProviderId, target: string) => void;
}

export function ProviderRoutesSection({
  snapshot,
  routes,
  currentCountry,
  hideIpMode,
  onBindProvider,
}: ProviderRoutesSectionProps) {
  const routeExplain = useExplainProps("route");
  const hasCustomBindings = Boolean(
    snapshot?.provider_routes &&
      Object.values(snapshot.provider_routes).some((target) => Boolean(target)),
  );
  const shouldDefaultOpen = routes.length >= 2 || hasCustomBindings;
  const [open, setOpen] = useState<boolean>(shouldDefaultOpen);

  useEffect(() => {
    if (shouldDefaultOpen) {
      setOpen(true);
    }
  }, [shouldDefaultOpen]);

  return (
    <Card>
      <button
        type="button"
        className="za-press za-grid2__toggle"
        aria-expanded={open}
        onClick={() => setOpen((prev) => !prev)}
        data-testid="provider-routes-toggle"
      >
        <span className="zs-row__icon">
          <Icon name="globe" />
        </span>
        <span className="zs-row__body">
          <span className="zc-provider-routes__title">{copy.routes.title}</span>
          <span className="zs-row__sub">{copy.routes.text}</span>
        </span>
        <Icon
          name="chev"
          className={cx("zc-provider-routes__chev", open && "zc-provider-routes__chev--open")}
        />
      </button>

      <Collapse open={open}>
        <div className="zc-provider-routes__body" data-testid="provider-routes-content">
          {PROVIDERS.map((p) => {
            const explicitBinding = snapshot?.provider_routes[p.id];
            const isDirectSentinel = explicitBinding === DIRECT_ROUTE_ID;
            const isDefaultEffective = !explicitBinding && Boolean(snapshot?.default_route_id);
            const currentValue = isDirectSentinel
              ? "direct"
              : explicitBinding || (isDefaultEffective ? "default" : "direct");

            const selectOptions = [
              { value: "direct", label: copy.routes.direct },
              ...(snapshot?.default_route_id
                ? [{ value: "default", label: copy.routes.default }]
                : []),
              ...routes.map((r) => ({
                value: r.id,
                label: formatRouteOptionLabel({
                  label: r.label,
                  country: resolveRouteCountry(r),
                  ipOrHost: formatRouteIdentifier(r, hideIpMode),
                  fallbackLabel: copy.key.defaultLabel,
                }),
              })),
            ];

            const exitCountry = resolveProviderExitCountry(p.id, snapshot, routes, currentCountry);
            const blockedCountry =
              exitCountry && exitCountry !== "--" && isCountryBlockedForProvider(p.id, exitCountry)
                ? exitCountry
                : null;

            return (
              <div key={p.id} className="zs-stack gap-2 p-2 rounded-lg bg-bg-2">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <span className="font-medium text-ink">{p.name}</span>
                  <div className="w-full sm:w-64">
                    <Select
                      options={selectOptions}
                      value={currentValue}
                      onChange={(e) => onBindProvider(p.id, e.target.value)}
                      aria-label={p.name}
                      {...routeExplain}
                    />
                  </div>
                </div>
                {blockedCountry && (
                  <Banner
                    tone="warn"
                    title={copy.routes.blockedCountryTitle(
                      p.name,
                      formatCountryWithCode(blockedCountry) || blockedCountry,
                    )}
                  >
                    {copy.routes.blockedCountryText}
                  </Banner>
                )}
              </div>
            );
          })}
        </div>
      </Collapse>
    </Card>
  );
}
