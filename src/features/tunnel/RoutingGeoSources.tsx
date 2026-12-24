import { useId, useState, type JSX } from "react";
import { Banner, Button } from "../../ui";
import type {
  GeoAssetsStatusDto,
  GeoSourceConfig,
  GeoSourcePreset,
} from "../../utils/api/tunnelRouting";
import {
  formatGeoStatusSummary,
  GEO_SOURCE_OPTIONS,
  isGeoAssetsReady,
} from "./routingRulesHelpers";

export interface RoutingGeoSourcesProps {
  geoStatus: GeoAssetsStatusDto;
  geoSource: GeoSourceConfig;
  busy: boolean;
  downloadingGeo: boolean;
  importingLocalGeo: boolean;
  showMissingGeoNotice: boolean;
  geoError: string | null;
  defaultLocalImportOpen?: boolean;
  onPresetChange: (preset: GeoSourcePreset) => void;
  onCustomUrlChange: (kind: "geosite" | "geoip", value: string) => void;
  onDownloadGeo: () => void;
  onImportLocal: (kind: "geosite" | "geoip", filePath: string) => Promise<boolean>;
}

/** Выбор источника Geo-баз, загрузка с зеркала и импорт локальных .dat файлов. */
export function RoutingGeoSources({
  geoStatus,
  geoSource,
  busy,
  downloadingGeo,
  importingLocalGeo,
  showMissingGeoNotice,
  geoError,
  defaultLocalImportOpen = false,
  onPresetChange,
  onCustomUrlChange,
  onDownloadGeo,
  onImportLocal,
}: RoutingGeoSourcesProps): JSX.Element {
  const sourceSelectId = useId();
  const [localOpen, setLocalOpen] = useState(defaultLocalImportOpen);
  const [localKind, setLocalKind] = useState<"geosite" | "geoip">("geosite");
  const [localPath, setLocalPath] = useState("");
  const geoReady = isGeoAssetsReady(geoStatus);
  const geoBusy = busy || downloadingGeo || importingLocalGeo;

  const handleLocalSubmit = () => {
    void onImportLocal(localKind, localPath).then((ok) => {
      if (ok) {
        setLocalPath("");
      }
    });
  };

  return (
    <div className="zr-block zr-geo-block">
      {showMissingGeoNotice && (
        <Banner
          tone="warn"
          title="Нужны Geo-базы для правил GeoSite / GeoIP"
          data-testid="routing-geo-missing-banner"
          action={
            <Button
              size="sm"
              variant="secondary"
              disabled={geoBusy}
              onClick={onDownloadGeo}
              data-explain="Загрузить geosite.dat и geoip.dat, чтобы правила GeoSite и GeoIP начали работать"
              data-testid="routing-geo-inline-download-btn"
            >
              {downloadingGeo ? "Загружаем Geo-базы…" : "Скачать Geo-базы сейчас"}
            </Button>
          }
        >
          Без файлов geosite.dat и geoip.dat эти правила не смогут сопоставлять категории и страны.
        </Banner>
      )}

      <div className="zr-geo-source-row">
        <label className="zr-geo-source-label" htmlFor={sourceSelectId}>
          Источник Geo-баз
        </label>
        <select
          id={sourceSelectId}
          aria-label="Источник Geo-баз"
          className="zs-input zr-select zr-geo-source-select"
          value={geoSource.preset}
          disabled={geoBusy}
          onChange={(e) => onPresetChange(e.target.value as GeoSourcePreset)}
          data-explain="Выберите репозиторий правил GeoSite и GeoIP или укажите свои HTTPS-ссылки"
          data-testid="routing-geo-source-select"
        >
          {GEO_SOURCE_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      </div>

      {geoSource.preset === "custom" && (
        <div className="zr-geo-custom-urls" data-testid="routing-geo-custom-urls">
          <input
            type="url"
            aria-label="geosite.dat URL"
            className="zs-input zr-geo-url-input"
            value={geoSource.custom_geosite_url ?? ""}
            disabled={geoBusy}
            placeholder="https://.../geosite.dat"
            onChange={(e) => onCustomUrlChange("geosite", e.target.value)}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            data-explain="Прямая HTTPS-ссылка на файл geosite.dat"
            data-testid="routing-geo-custom-geosite"
          />
          <input
            type="url"
            aria-label="geoip.dat URL"
            className="zs-input zr-geo-url-input"
            value={geoSource.custom_geoip_url ?? ""}
            disabled={geoBusy}
            placeholder="https://.../geoip.dat"
            onChange={(e) => onCustomUrlChange("geoip", e.target.value)}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            data-explain="Прямая HTTPS-ссылка на файл geoip.dat"
            data-testid="routing-geo-custom-geoip"
          />
        </div>
      )}

      <div className="zr-geo-strip" data-testid="routing-geo-strip">
        <span className="zr-geo-strip__text">{formatGeoStatusSummary(geoStatus)}</span>
        <span className="zr-geo-strip__actions">
          <Button
            size="sm"
            variant={geoReady ? "quiet" : "secondary"}
            icon={geoReady ? "refresh" : "download"}
            className="zr-geo-btn"
            disabled={geoBusy}
            onClick={onDownloadGeo}
            data-explain="Скачать или обновить geosite.dat и geoip.dat из выбранного источника"
            data-testid="routing-geo-action-btn"
          >
            {downloadingGeo ? "Загружаем…" : "Скачать / Обновить"}
          </Button>
          <Button
            size="sm"
            variant="quiet"
            icon="folder"
            className="zr-geo-btn"
            aria-expanded={localOpen}
            disabled={geoBusy}
            onClick={() => setLocalOpen((prev) => !prev)}
            data-explain="Импортировать локальный файл geosite.dat или geoip.dat с диска"
            data-testid="routing-geo-local-toggle-btn"
          >
            Загрузить .dat
          </Button>
        </span>
      </div>

      {localOpen && (
        <div className="zr-geo-local-row" data-testid="routing-geo-local-row">
          <select
            aria-label="Тип локального файла Geo-DB"
            className="zs-input zr-select zr-geo-local-kind"
            value={localKind}
            disabled={geoBusy}
            onChange={(e) => setLocalKind(e.target.value as "geosite" | "geoip")}
            data-explain="Выберите тип файла: geosite.dat или geoip.dat"
            data-testid="routing-geo-local-kind"
          >
            <option value="geosite">geosite.dat</option>
            <option value="geoip">geoip.dat</option>
          </select>

          <input
            type="text"
            aria-label="Путь к локальному файлу .dat"
            className="zs-input zr-geo-local-path"
            value={localPath}
            disabled={geoBusy}
            placeholder="/путь/к/geosite.dat"
            onChange={(e) => setLocalPath(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.nativeEvent.isComposing && e.keyCode !== 229) {
                e.preventDefault();
                handleLocalSubmit();
              }
            }}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            data-explain="Полный путь к локальному файлу geosite.dat или geoip.dat на диске"
            data-testid="routing-geo-local-path"
          />

          <Button
            size="md"
            variant="secondary"
            className="zr-geo-local-btn"
            disabled={geoBusy}
            onClick={handleLocalSubmit}
            data-explain="Скопировать локальный .dat файл в рабочую папку Заставы"
            data-testid="routing-geo-local-submit"
          >
            {importingLocalGeo ? "Импорт…" : "Импортировать"}
          </Button>
        </div>
      )}

      {geoError && (
        <p className="zr-error" role="alert" data-testid="routing-geo-error">
          {geoError}
        </p>
      )}
    </div>
  );
}
