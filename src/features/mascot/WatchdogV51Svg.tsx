import type { MascotMoodV51 } from "../shell-v4/types";
import { useMascotPause } from "./useMascotPause";

export interface WatchdogV51SvgProps {
  mood?: MascotMoodV51;
  label?: string;
  decorative?: boolean;
  className?: string;
}

export interface WatchdogPawsProps {
  mood?: MascotMoodV51;
  paused?: boolean;
  className?: string;
}

/** Векторный Страж Заставы v5.1 — точный перенос макета mascot.svg без сырых цветов. */
export function WatchdogV51Svg({
  mood = "m-on",
  label = "Страж Заставы",
  decorative = false,
  className,
}: WatchdogV51SvgProps) {
  const cls = ["dg", mood, className ?? ""].filter(Boolean).join(" ");
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      className={cls}
      viewBox="0 0 240 210"
      role={decorative ? undefined : "img"}
      aria-label={decorative ? undefined : label}
      aria-hidden={decorative ? true : undefined}
    >
      <g className="d-b">
        <path className="fl" d="M34 210C36 158 66 128 120 128S204 158 206 210Z" fill="var(--cl, var(--mascot-cloak))" />
        <path className="fl" d="M120 128C174 128 204 158 206 210H120Z" fill="var(--cs, var(--mascot-cloak-shade))" />
        <path d="M88 134L120 190L152 134C142 128 98 128 88 134Z" fill="var(--mz, var(--mascot-muzzle))" />
        <g className="d-sh">
          <path
            className="fl"
            d="M120 146L139 153V168C139 181 130 189 120 193C110 189 101 181 101 168V153Z"
            fill="var(--sh, var(--on-brand))"
          />
          <path
            d="M112 168l6 6 11-12"
            fill="none"
            stroke="var(--on, var(--brand))"
            strokeWidth="4.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </g>
      </g>
      <g className="d-hp">
        <g className="d-hl">
          <g className="d-elp">
            <g className="d-el">
              <path d="M62 72C48 44 44 20 50 8C54 1 62 3 68 9C82 22 94 38 100 60Z" fill="var(--furs, var(--mascot-fur-shade))" />
              <path d="M68 62C57 42 54 26 57 17C66 24 78 38 86 54Z" fill="var(--mascot-ear-inner)" />
            </g>
          </g>
          <g className="d-erp">
            <g className="d-er">
              <path d="M178 72C192 44 196 20 190 8C186 1 178 3 172 9C158 22 146 38 140 60Z" fill="var(--furs, var(--mascot-fur-shade))" />
              <path d="M172 62C183 42 186 26 183 17C174 24 162 38 154 54Z" fill="var(--mascot-ear-inner)" />
            </g>
          </g>
          <path
            d="M52 92C52 56 82 34 120 34S188 56 188 92C188 108 182 118 172 126C160 138 142 146 120 146S80 138 68 126C58 118 52 108 52 92Z"
            fill="var(--fur, var(--mascot-fur))"
          />
          <path
            d="M120 34C129 34 131 38 130 48C129 64 134 76 146 84C164 90 172 100 172 112C172 134 146 150 120 150S68 134 68 112C68 100 76 90 94 84C106 76 111 64 110 48C109 38 111 34 120 34Z"
            fill="var(--mz, var(--mascot-muzzle))"
          />
          <g className="d-mo">
            <path d="M104 121C108 126 132 126 136 121C136 134 129 142 120 142S104 134 104 121Z" fill="var(--mascot-mouth-bg)" />
            <path d="M111 133C114 129 126 129 129 133C128 139 125 142 120 142S112 139 111 133Z" fill="var(--mascot-tongue)" />
          </g>
          <path
            className="d-mc"
            d="M120 114V121M120 121C115 128 107 128 103 123M120 121C125 128 133 128 137 123"
            fill="none"
            stroke="var(--eye, var(--mascot-eye))"
            strokeWidth="3.6"
            strokeLinecap="round"
          />
          <g className="d-n">
            <path d="M106 101C106 96 112 94 120 94S134 96 134 101C134 108 126 114 120 114S106 108 106 101Z" fill="var(--eye, var(--mascot-eye))" />
            <path d="M112 99.5q4-2.4 9-2" fill="none" stroke="var(--mascot-glint)" strokeOpacity=".35" strokeWidth="2.2" strokeLinecap="round" />
          </g>
          <path className="d-br" d="M74 67l17 4M166 67l-17 4" fill="none" stroke="var(--furs, var(--mascot-fur-shade))" strokeWidth="5" strokeLinecap="round" />
          <g className="d-eo">
            <g className="d-ep">
              <g className="d-ey">
                <circle cx="86" cy="82" r="8.5" fill="var(--eye, var(--mascot-eye))" />
                <circle cx="154" cy="82" r="8.5" fill="var(--eye, var(--mascot-eye))" />
                <circle cx="89" cy="79" r="2.8" fill="var(--mascot-glint)" />
                <circle cx="157" cy="79" r="2.8" fill="var(--mascot-glint)" />
              </g>
            </g>
          </g>
          <path className="d-ec" d="M76 83q10 8 20 0M144 83q10 8 20 0" fill="none" stroke="var(--eye, var(--mascot-eye))" strokeWidth="4" strokeLinecap="round" />
          <path className="d-eh" d="M76 86q10-11 20 0M144 86q10-11 20 0" fill="none" stroke="var(--eye, var(--mascot-eye))" strokeWidth="4.4" strokeLinecap="round" />
        </g>
      </g>
    </svg>
  );
}

/** Лапы Стража v5.1, опирающиеся на край листа или капсулы — точный перенос mascot-paws.svg. */
export function WatchdogPaws({ mood = "m-on", paused = false, className }: WatchdogPawsProps) {
  const { paused: autoPaused } = useMascotPause(paused);
  const svgClass = ["paws", "pw", mood, autoPaused ? "zs-mascot--paused" : "", className ?? ""]
    .filter(Boolean)
    .join(" ");

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      className={svgClass}
      viewBox="0 0 240 40"
      aria-hidden="true"
      data-mascot-mood={mood}
      data-mascot-paused={autoPaused ? "true" : "false"}
    >
      <g className="p-l">
        <path d="M42 36V20C42 8 50 2 62 2S82 8 82 20V36C82 39 80 40 78 40H46C44 40 42 39 42 36Z" fill="var(--mz, var(--mascot-muzzle))" />
        <path d="M55 26V38M69 26V38" stroke="var(--furs, var(--mascot-fur-shade))" strokeWidth="3" strokeLinecap="round" />
      </g>
      <g className="p-r">
        <path d="M158 36V20C158 8 166 2 178 2S198 8 198 20V36C198 39 196 40 194 40H162C160 40 158 39 158 36Z" fill="var(--mz, var(--mascot-muzzle))" />
        <path d="M171 26V38M185 26V38" stroke="var(--furs, var(--mascot-fur-shade))" strokeWidth="3" strokeLinecap="round" />
      </g>
    </svg>
  );
}
