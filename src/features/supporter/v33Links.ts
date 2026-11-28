export const ZASTAVA_BOT_URL = "https://t.me/zastava_app_bot";
export const ZASTAVA_GIFT_72H_URL = "https://t.me/zastava_app_bot?start=gift_create";

export interface ZastavaSiteUtilityLink {
  id: "status" | "pay" | "risk" | "antigravity";
  title: string;
  sub: string;
  url: string;
}

export const ZASTAVA_SITE_UTILITIES: ZastavaSiteUtilityLink[] = [
  {
    id: "status",
    title: "Индекс работы ИИ",
    sub: "zastava.site/status — какие карты и маршруты работают сейчас",
    url: "https://zastava.site/status",
  },
  {
    id: "pay",
    title: "Проверка готовности к оплате",
    sub: "zastava.site/pay — проверка карты и правил до оплаты",
    url: "https://zastava.site/pay",
  },
  {
    id: "risk",
    title: "Тест риска проверки за 15 секунд",
    sub: "zastava.site/risk — быстрая самопроверка без ввода личных данных",
    url: "https://zastava.site/risk",
  },
  {
    id: "antigravity",
    title: "Разблокировать Gemini / Antigravity",
    sub: "zastava.site/antigravity — 3 шага без сторонних патчеров",
    url: "https://zastava.site/antigravity",
  },
];
