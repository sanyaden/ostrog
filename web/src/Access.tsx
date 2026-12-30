// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0
import { type FormEvent, type ReactNode, useCallback, useEffect, useMemo, useState } from "react";
import { type Access, ApiError, type HeldAccess, type PrincipalEntry, type Securable, accessTo, changeAccess, listAccess, listPrincipals, principalAccess } from "./api";
import { type T, kindIcon, kindName } from "./Bits";
import { Icon } from "./Icon";
import type { Key } from "./i18n";

/** Sets of privileges that people think in. Only those that can be given here are offered. */
const ROLES: { name: Key; privileges: string[] }[] = [
  { name: "rights.role.see", privileges: ["BROWSE"] },
  { name: "rights.role.read", privileges: ["BROWSE", "SELECT"] },
  { name: "rights.role.edit", privileges: ["BROWSE", "SELECT", "MODIFY"] },
  { name: "rights.role.manage", privileges: ["BROWSE", "SELECT", "MODIFY", "MANAGE"] },
];

const EXPLAINED = ["USE_CATALOG", "USE_SCHEMA", "BROWSE", "SELECT", "MODIFY", "CREATE_SCHEMA", "CREATE_TABLE", "CREATE_VOLUME", "CREATE_FUNCTION", "CREATE_MODEL", "MANAGE"] as const;
function meaning(privilege: string, t: T): string {
  const known = EXPLAINED.find((p) => p === privilege);
  return known ? t(`priv.${known}`) : privilege;
}

function People({ id, people, t }: { id: string; people: PrincipalEntry[]; t: T }) {
  return (
    <datalist id={id}>
      {people.map((p) => (
        <option key={p.ref} value={p.ref}>
          {p.kind === "group" ? t("rights.members", { n: p.members }) : p.groups.join(", ")}
        </option>
      ))}
    </datalist>
  );
}

type Note = "forbidden" | "invalid" | "unavailable" | "gone";

/** Who may do what with one catalog, schema or object, and the way to change it. */
export function AccessPanel({ name, csrf, t, onChanged, onOpen, onError }: { name: string; csrf: string; t: T; onChanged?: () => void; onOpen?: (name: string) => void; onError: (error: ApiError) => ReactNode }) {
  const [access, setAccess] = useState<Access | null>(null);
  const [people, setPeople] = useState<PrincipalEntry[]>([]);
  const [error, setError] = useState<ApiError | null>(null);
  const [note, setNote] = useState<Note | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [grantee, setGrantee] = useState("");
  const [picked, setPicked] = useState<string[]>(["BROWSE", "SELECT"]);
  const [taking, setTaking] = useState<{ grantee: string; privilege: string } | null>(null);
  const [owner, setOwner] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    accessTo(name)
      .then((a) => {
        if (!current) return;
        setAccess(a);
        // The names help to fill the form in; without them it still works.
        if (a.mayManage) listPrincipals().then((l) => current && setPeople(l)).catch(() => {});
      })
      .catch((e: unknown) => current && setError(e instanceof ApiError ? e : new ApiError(null)));
    return () => {
      current = false;
    };
  }, [name]);

  const change = (op: "grant" | "revoke" | "owner", to: string, privileges: string[] = []) => {
    setBusy(true);
    setNote(null);
    setSaved(false);
    return changeAccess(csrf, name, op, to, privileges)
      .then((a) => {
        if (a) setAccess(a);
        else setNote("gone");
        setSaved(a !== null);
        setTaking(null);
        setOwner(null);
        onChanged?.();
        return true;
      })
      .catch((e: unknown) => {
        const err = e instanceof ApiError ? e : new ApiError(null);
        if (err.status === 403) setNote("forbidden");
        else if (err.status === 400) setNote("invalid");
        else if (err.status === 503) setNote("unavailable");
        else setError(err);
        return false;
      })
      .finally(() => setBusy(false));
  };

  if (error) return <>{onError(error)}</>;
  if (!access)
    return (
      <p role="status" className="loading">
        {t("rights.loading")}
      </p>
    );
  if (note === "gone") return <p role="status">{t("rights.note.gone")}</p>;

  const give = (event: FormEvent) => {
    event.preventDefault();
    change("grant", grantee.trim(), access.privileges.filter((p) => picked.includes(p))).then((ok) => ok && setGrantee(""));
  };
  const holders = [...new Set(access.grants.map((g) => g.grantee))];
  const same = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x));

  return (
    <div className="rights">
      <dl className="facts">
        <dt>{t("catalog.owner")}</dt>
        <dd>
          {access.owner || t("catalog.none")}
          {access.ownerFrom && <span className="hint"> {t("rights.from", { name: access.ownerFrom })}</span>}{" "}
          {access.mayTransfer && owner === null && (
            <button type="button" className="link" onClick={() => setOwner("")}>
              {t("rights.transfer")}
            </button>
          )}
          {owner !== null && (
            <form
              className="inline-form"
              onSubmit={(e) => {
                e.preventDefault();
                change("owner", owner.trim());
              }}
            >
              <label>
                <span>{t("rights.newOwner")}</span>
                <input type="text" list="people-owner" required maxLength={300} value={owner} placeholder="user:… / group:…" onChange={(e) => setOwner(e.target.value)} />
              </label>
              <button type="submit" disabled={busy}>
                {t("rights.transferDo")}
              </button>
              <button type="button" onClick={() => setOwner(null)}>
                {t("file.deleteCancel")}
              </button>
              <span className="hint">{t("rights.transferHint")}</span>
              <People id="people-owner" people={people} t={t} />
            </form>
          )}
        </dd>
        <dt>{t("rights.mine")}</dt>
        <dd>
          {access.mine.length === 0 ? (
            t("rights.none")
          ) : (
            <span className="tags">
              {access.mine.map((p) => (
                <span key={p} className="badge" title={meaning(p, t)}>
                  {p}
                </span>
              ))}
            </span>
          )}
        </dd>
      </dl>
      {saved && <p role="status">{t("rights.saved")}</p>}
      {note && <p role="alert">{t(`rights.note.${note}`)}</p>}

      {access.mayManage && (
        <form className="stack-form wide" aria-label={t("rights.give")} onSubmit={give}>
          <h2>{t("rights.give")}</h2>
          <div className="fields">
            <label>
              <span>{t("rights.whom")}</span>
              <input type="text" list="people-grant" required maxLength={300} value={grantee} placeholder="user:… / group:… / sp:…" onChange={(e) => setGrantee(e.target.value)} />
            </label>
            <People id="people-grant" people={people} t={t} />
            <div className="roles" role="group" aria-label={t("rights.roles")}>
              {ROLES.filter((r) => r.privileges.every((p) => access.privileges.includes(p))).map((r) => (
                <button key={r.name} type="button" aria-pressed={same(picked, r.privileges)} onClick={() => setPicked(r.privileges)}>
                  {t(r.name)}
                </button>
              ))}
            </div>
          </div>
          <fieldset className="checks">
            <legend className="visually-hidden">{t("rights.privileges")}</legend>
            {access.privileges.map((p) => (
              <label key={p}>
                <input type="checkbox" checked={picked.includes(p)} onChange={(e) => setPicked((now) => (e.target.checked ? [...now, p] : now.filter((x) => x !== p)))} />
                <span>
                  <strong>{p}</strong> <span className="hint">{meaning(p, t)}</span>
                </span>
              </label>
            ))}
          </fieldset>
          <button type="submit" disabled={busy || !access.privileges.some((p) => picked.includes(p))}>
            {t("rights.giveDo")}
          </button>
        </form>
      )}

      <h2>{t("rights.who")}</h2>
      {!access.listed ? (
        <p className="empty">{t("rights.notListed")}</p>
      ) : holders.length === 0 ? (
        <p className="empty">{t("rights.nobody")}</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">{t("rights.whom")}</th>
                <th scope="col">{t("rights.here")}</th>
                <th scope="col">{t("rights.above")}</th>
              </tr>
            </thead>
            <tbody>
              {holders.map((who) => {
                const lines = access.grants.filter((g) => g.grantee === who);
                const above = lines.filter((g) => g.from !== access.name);
                return (
                  <tr key={who}>
                    <th scope="row">{who}</th>
                    <td>
                      <span className="tags">
                        {lines
                          .filter((g) => g.from === access.name)
                          .map((g) => (
                            <span key={g.privilege} className="badge removable" title={meaning(g.privilege, t)}>
                              {g.privilege}
                              {access.mayManage && (
                                <button type="button" aria-label={t("rights.take", { privilege: g.privilege, who })} disabled={busy} onClick={() => setTaking({ grantee: who, privilege: g.privilege })}>
                                  <Icon name="close" size={12} />
                                </button>
                              )}
                            </span>
                          ))}
                      </span>
                      {taking?.grantee === who && (
                        <div className="confirm">
                          <p>{t("rights.takeAsk", { privilege: taking.privilege, who })}</p>
                          <div className="actions">
                            <button type="button" className="danger solid" disabled={busy} onClick={() => change("revoke", who, [taking.privilege])}>
                              {t("rights.takeDo")}
                            </button>
                            <button type="button" disabled={busy} onClick={() => setTaking(null)}>
                              {t("file.deleteCancel")}
                            </button>
                          </div>
                        </div>
                      )}
                    </td>
                    <td>
                      {[...new Set(above.map((g) => g.from))].map((from) => (
                        <div key={from}>
                          {above
                            .filter((g) => g.from === from)
                            .map((g) => g.privilege)
                            .join(", ")}{" "}
                          {onOpen ? (
                            <button type="button" className="link" onClick={() => onOpen(from)}>
                              {t("rights.from", { name: from })}
                            </button>
                          ) : (
                            <span className="hint">{t("rights.from", { name: from })}</span>
                          )}
                        </div>
                      ))}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <p className="hint">{t("rights.policies")}</p>
    </div>
  );
}

function Holder({ who, t, onOpen, onError }: { who: string; t: T; onOpen: (name: string) => void; onError: (error: ApiError) => ReactNode }) {
  const [list, setList] = useState<HeldAccess[] | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  useEffect(() => {
    let current = true;
    setList(null);
    setError(null);
    principalAccess(who)
      .then((l) => current && setList(l))
      .catch((e: unknown) => current && setError(e instanceof ApiError ? e : new ApiError(null)));
    return () => {
      current = false;
    };
  }, [who]);
  if (error) return <>{onError(error)}</>;
  if (!list)
    return (
      <p role="status" className="loading">
        {t("rights.loading")}
      </p>
    );
  if (list.length === 0) return <p className="empty">{t("rights.holdsNothing")}</p>;
  return (
    <table>
      <thead>
        <tr>
          <th scope="col">{t("rights.on")}</th>
          <th scope="col">{t("rights.what")}</th>
          <th scope="col">{t("rights.via")}</th>
        </tr>
      </thead>
      <tbody>
        {list.map((h) => (
          <tr key={h.name + h.via}>
            <th scope="row">
              <button type="button" className="link" onClick={() => onOpen(h.name)}>
                {h.name}
              </button>
            </th>
            <td>
              <span className="tags">
                {h.owner && <span className="badge class">{t("catalog.owner")}</span>}
                {h.privileges.map((p) => (
                  <span key={p} className="badge" title={meaning(p, t)}>
                    {p}
                  </span>
                ))}
              </span>
            </td>
            <td>{h.via === who ? t("rights.direct") : h.via}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** Access by place (catalog, schema, object) and by person, group or agent. */
export function RightsPage({ csrf, t, onError }: { csrf: string; t: T; onError: (error: ApiError) => ReactNode }) {
  const [list, setList] = useState<Securable[] | null>(null);
  const [people, setPeople] = useState<PrincipalEntry[] | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [byPerson, setByPerson] = useState(false);
  const [text, setText] = useState("");
  const [open, setOpen] = useState(() => new URLSearchParams(window.location.search).get("on") ?? "");
  const [who, setWho] = useState("");

  const load = useCallback(() => {
    listAccess()
      .then(setList)
      .catch((e: unknown) => setError(e instanceof ApiError ? e : new ApiError(null)));
  }, []);
  useEffect(load, [load]);
  useEffect(() => {
    // Refused to those who manage nothing: then there is no view by person.
    listPrincipals()
      .then(setPeople)
      .catch(() => setPeople(null));
  }, []);

  const show = (name: string) => {
    setByPerson(false);
    setOpen(name);
    window.history.replaceState(null, "", window.location.pathname + (name ? "?on=" + encodeURIComponent(name) : ""));
  };
  const q = text.trim().toLowerCase();
  const places = useMemo(() => (list ?? []).filter((s) => q === "" || s.name.toLowerCase().includes(q)), [list, q]);
  const persons = (people ?? []).filter((p) => q === "" || p.ref.toLowerCase().includes(q));

  return (
    <section aria-labelledby="page-title">
      <h1 id="page-title">{t("rights.title")}</h1>
      <p>{t("rights.intro")}</p>
      {error && onError(error)}
      {list === null && !error && (
        <p role="status" className="loading">
          {t("rights.loading")}
        </p>
      )}
      {list && (
        <div className="split">
          <aside className="filter" aria-label={t("rights.places")}>
            {people && (
              <div className="switch" role="group" aria-label={t("rights.view")}>
                <button type="button" aria-pressed={!byPerson} onClick={() => setByPerson(false)}>
                  {t("rights.byPlace")}
                </button>
                <button type="button" aria-pressed={byPerson} onClick={() => setByPerson(true)}>
                  {t("rights.byPerson")}
                </button>
              </div>
            )}
            <input type="search" aria-label={t("rights.find")} placeholder={t("rights.find")} value={text} onChange={(e) => setText(e.target.value)} />
            <div className="tree">
              {byPerson
                ? persons.map((p) => (
                    <button key={p.ref} type="button" className="folder" aria-pressed={who === p.ref} onClick={() => setWho(p.ref)}>
                      <span>{p.ref}</span>
                      {p.kind === "group" && <span className="count">{p.members}</span>}
                    </button>
                  ))
                : places.map((s) => (
                    <button key={s.name} type="button" className={"folder level-" + s.level} aria-pressed={open === s.name} title={s.type ? kindName(s.type, t) : undefined} onClick={() => show(s.name)}>
                      <Icon name={s.level === 1 ? "catalog" : s.level === 2 ? "schema" : kindIcon(s.type)} size={16} />
                      <span>{q ? s.name : s.name.slice(s.name.lastIndexOf(".") + 1)}</span>
                      {s.grants > 0 && <span className="count">{s.grants}</span>}
                    </button>
                  ))}
            </div>
          </aside>
          <div className="results">
            {byPerson ? (
              who === "" ? (
                <p className="empty">{t("rights.pickPerson")}</p>
              ) : (
                <>
                  <h2>{who}</h2>
                  <Holder who={who} t={t} onOpen={show} onError={onError} />
                </>
              )
            ) : open === "" ? (
              <p className="empty">{t("rights.pickPlace")}</p>
            ) : (
              <>
                <h2>{open}</h2>
                <AccessPanel key={open} name={open} csrf={csrf} t={t} onChanged={load} onOpen={show} onError={onError} />
              </>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
