// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

export type Lang = "uk" | "en";

const uk = {
  "nav.label": "Розділи",
  "nav.search": "Пошук",
  "nav.add": "Додати дані",
  "nav.tags": "Теги й клас даних",
  "nav.reviews": "Черга перевірок",
  "nav.access": "Пояснення доступу",
  "nav.audit": "Аудит",
  "nav.state": "Політики і стан",
  "lang.label": "Мова",
  "signin.pending": "Вхід ще не підключено",
  "stub.title": "Розділ ще не зроблено",
  "stub.body": "Це каркас інтерфейсу. Розділ з'явиться, коли для нього буде готовий маршрут API.",
  "state.title": "Стан сервісу",
  "state.loading": "Запитую стан…",
  "state.refresh": "Оновити",
  "state.live": "Сервіс відповідає",
  "state.ready": "Готовий до роботи",
  "state.notReady": "Не готовий",
  "state.policies": "Версія політик",
  "state.objects": "Зареєстровано об'єктів",
  "state.audit": "Сховище аудиту",
  "error.title": "Не вдалося отримати дані",
  "error.unreachable": "Сервіс не відповів. Це помилка, а не порожній результат.",
  "error.status": "Сервіс відповів помилкою {status}.",
  "notfound.title": "Такої сторінки немає",
} as const;

export type Key = keyof typeof uk;

const en: Record<Key, string> = {
  "nav.label": "Sections",
  "nav.search": "Search",
  "nav.add": "Add data",
  "nav.tags": "Tags and data class",
  "nav.reviews": "Review queue",
  "nav.access": "Access explainer",
  "nav.audit": "Audit",
  "nav.state": "Policies and state",
  "lang.label": "Language",
  "signin.pending": "Sign-in is not connected yet",
  "stub.title": "This section is not built yet",
  "stub.body": "This is the skeleton of the interface. The section appears once its API route exists.",
  "state.title": "Service state",
  "state.loading": "Asking for the state…",
  "state.refresh": "Refresh",
  "state.live": "The service answers",
  "state.ready": "Ready",
  "state.notReady": "Not ready",
  "state.policies": "Policy version",
  "state.objects": "Registered objects",
  "state.audit": "Audit storage",
  "error.title": "Could not get the data",
  "error.unreachable": "The service did not answer. This is an error, not an empty result.",
  "error.status": "The service answered with error {status}.",
  "notfound.title": "There is no such page",
};

const dictionaries: Record<Lang, Record<Key, string>> = { uk, en };
const STORAGE_KEY = "ostrog.lang";

export function initialLang(): Lang {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "uk" || saved === "en") return saved;
  } catch {
    // Storage can be unavailable; the default language still works.
  }
  return "uk";
}

export function saveLang(lang: Lang): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, lang);
  } catch {
    // See initialLang.
  }
}

export function translate(lang: Lang, key: Key, vars: Record<string, string | number> = {}): string {
  let text: string = dictionaries[lang][key];
  for (const [name, value] of Object.entries(vars)) text = text.replace(`{${name}}`, String(value));
  return text;
}
