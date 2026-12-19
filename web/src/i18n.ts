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
  "nav.label": "Розділи",
  "nav.catalog": "Каталог",
  "nav.state": "Стан сервісу",
  "catalog.title": "Каталог",
  "catalog.search": "Пошук за назвою, описом, колонкою або тегом",
  "catalog.find": "Знайти",
  "catalog.loading": "Шукаю…",
  "catalog.total": "Знайдено об'єктів: {total}",
  "catalog.empty": "Немає об'єктів, які ви маєте право бачити і які відповідають пошуку.",
  "catalog.filters": "Фільтри",
  "catalog.reset": "Скинути фільтри",
  "catalog.type": "Тип",
  "catalog.class": "Клас даних",
  "catalog.tag": "Тег",
  "catalog.owner": "Власник",
  "catalog.none": "не вказано",
  "catalog.name": "Назва",
  "catalog.description": "Опис",
  "catalog.tags": "Теги",
  "catalog.access": "Читання",
  "catalog.readable": "дозволено",
  "catalog.notReadable": "немає доступу",
  "catalog.range": "Показано {from}–{to} з {total}",
  "catalog.prev": "Попередні",
  "catalog.next": "Наступні",
  "catalog.signIn": "Каталог показує лише те, що ви маєте право бачити, тому спершу увійдіть.",
  "object.back": "До каталогу",
  "object.loading": "Відкриваю об'єкт…",
  "object.missing": "Такого об'єкта немає або ви не маєте права його бачити.",
  "object.reading": "Читання даних",
  "object.readable": "дозволено",
  "object.filtered": "дозволено, частину рядків приховано політикою",
  "object.notReadable": "немає доступу: ви бачите лише опис об'єкта",
  "object.columns": "Колонки",
  "object.noColumns": "Колонки не зареєстровано.",
  "object.column": "Колонка",
  "object.masked": "значення замасковано",
  "object.actions": "Дії",
  "object.class.label": "Новий клас даних",
  "object.class.change": "Змінити клас",
  "object.class.max": "Найвищий клас для цієї схеми: {max}.",
  "object.class.applied": "Клас змінено.",
  "object.class.review": "Зниження класу чекає на схвалення служби безпеки. До того діє попередній клас.",
  "object.class.refused": "Змінити клас уже не можна: ви не маєте права MODIFY на цей об'єкт. Дії оновлено.",
  "object.class.invalid": "Сервіс не прийняв цей клас для цього об'єкта.",
  "object.class.needs_modify": "Щоб змінити клас даних, потрібне право MODIFY на цей об'єкт.",
  "object.class.not_a_person": "Клас даних змінює лише людина, не агент.",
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
  "nav.label": "Sections",
  "nav.catalog": "Catalog",
  "nav.state": "Service state",
  "catalog.title": "Catalog",
  "catalog.search": "Search by name, description, column or tag",
  "catalog.find": "Find",
  "catalog.loading": "Searching…",
  "catalog.total": "Objects found: {total}",
  "catalog.empty": "No objects that you are allowed to see match the search.",
  "catalog.filters": "Filters",
  "catalog.reset": "Clear filters",
  "catalog.type": "Type",
  "catalog.class": "Data class",
  "catalog.tag": "Tag",
  "catalog.owner": "Owner",
  "catalog.none": "not set",
  "catalog.name": "Name",
  "catalog.description": "Description",
  "catalog.tags": "Tags",
  "catalog.access": "Reading",
  "catalog.readable": "allowed",
  "catalog.notReadable": "no access",
  "catalog.range": "Showing {from}–{to} of {total}",
  "catalog.prev": "Previous",
  "catalog.next": "Next",
  "catalog.signIn": "The catalog shows only what you are allowed to see, so sign in first.",
  "object.back": "To the catalog",
  "object.loading": "Opening the object…",
  "object.missing": "There is no such object, or you are not allowed to see it.",
  "object.reading": "Reading the data",
  "object.readable": "allowed",
  "object.filtered": "allowed, with some rows hidden by a policy",
  "object.notReadable": "no access: you see only the object's description",
  "object.columns": "Columns",
  "object.noColumns": "No columns are registered.",
  "object.column": "Column",
  "object.masked": "values are masked",
  "object.actions": "Actions",
  "object.class.label": "New data class",
  "object.class.change": "Change the class",
  "object.class.max": "The highest class for this schema: {max}.",
  "object.class.applied": "The class was changed.",
  "object.class.review": "Lowering the class waits for approval by security. Until then the old class applies.",
  "object.class.refused": "The class can no longer be changed: you hold no MODIFY on this object. The actions were reloaded.",
  "object.class.invalid": "The service did not accept this class for this object.",
  "object.class.needs_modify": "Changing the data class needs MODIFY on this object.",
  "object.class.not_a_person": "Only a person changes a data class, not an agent.",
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
