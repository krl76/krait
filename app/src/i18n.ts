import i18n from "i18next";
import { initReactI18next } from "react-i18next";

import en from "../../locales/en/common.json";
import es from "../../locales/es/common.json";
import ru from "../../locales/ru/common.json";
import zhCN from "../../locales/zh-CN/common.json";
import type { LocaleCode, LocalizedText } from "./types/krait";

export const SUPPORTED_LOCALES: ReadonlyArray<{
  code: LocaleCode;
  label: string;
}> = [
  { code: "en", label: "English" },
  { code: "ru", label: "Русский" },
  { code: "es", label: "Español" },
  { code: "zh-CN", label: "简体中文" },
];

if (!i18n.isInitialized) {
  void i18n.use(initReactI18next).init({
    resources: {
      en: { translation: en },
      ru: { translation: ru },
      es: { translation: es },
      "zh-CN": { translation: zhCN },
    },
    lng: "en",
    fallbackLng: "en",
    interpolation: {
      escapeValue: false,
    },
    returnNull: false,
  });
}

export function formatLocalizedText(text: LocalizedText): string {
  return i18n.t(text.key, {
    defaultValue: text.key,
    ...(text.params ?? {}),
  });
}

export { i18n };
