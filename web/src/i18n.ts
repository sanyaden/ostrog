// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

export type Lang = "uk" | "en";

const uk = {
  "lang.label": "Мова",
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
  "notfound.back": "До стану сервісу",
  "session.signIn": "Увійти",
  "session.signOut": "Вийти",
  "session.groups": "Групи: {groups}",
  "session.noGroups": "Без груп",
  "session.unknown": "Не вдалося дізнатися, чи ви увійшли.",
  "session.signOutFailed": "Не вдалося вийти. Сесія ще діє.",
  "refused.title": "Увійти не вдалося",
  "refused.state": "Цей вхід почали не в цьому браузері або він застарів. Почніть вхід ще раз.",
  "refused.provider": "Провайдер входу відмовив або не відповів.",
  "refused.token": "Відповідь провайдера входу не пройшла перевірку.",
  "refused.person": "Провайдер вас упізнав, але Ostrog не має вас серед активних користувачів. Зверніться до адміністратора.",
  "refused.other": "Причина є в журналі аудиту: відмову там зафіксовано.",
  "refused.retry": "Спробувати ще раз",
} as const;

export type Key = keyof typeof uk;

const en: Record<Key, string> = {
  "lang.label": "Language",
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
  "notfound.back": "To the service state",
  "session.signIn": "Sign in",
  "session.signOut": "Sign out",
  "session.groups": "Groups: {groups}",
  "session.noGroups": "No groups",
  "session.unknown": "Could not find out whether you are signed in.",
  "session.signOutFailed": "Could not sign out. The session is still open.",
  "refused.title": "Sign-in did not succeed",
  "refused.state": "This sign-in was started in another browser, or it is too old. Start again.",
  "refused.provider": "The identity provider refused or did not answer.",
  "refused.token": "The identity provider's answer did not pass validation.",
  "refused.person": "The identity provider knows you, but Ostrog does not hold you as an active user. Ask an administrator.",
  "refused.other": "The refusal is in the audit log with its reason.",
  "refused.retry": "Try again",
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
