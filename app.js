/* 확률과 통계 개념 노트 — 단원마다 7부분: 왜 배우나 · 누가 왜 만들었나 · 어디에 쓰이나 · 개념의 뿌리(인터랙티브 그래프)
 *   · 자주 흔들리는 지점 · 설명해 보기 · 개념 지도.
 * 게시된 사이트: data/content.enc (비밀번호로 암호화한 묶음, scripts/publish_web.py 가 만든다)
 *   암호화 형식은 01_ENG1~3 과 같다: PBKDF2-SHA256 → AES-256-GCM (+gzip).
 * 로컬 미리보기(web/ 폴더): content.enc 가 없으면 data/*.json 평문을 읽는다.
 * 화면:  #/ 홈 · #/u/<단원>/<탭> · #/ask?ref=
 * 글 표기: $인라인 수식$  $$가운데 수식$$ (KaTeX) · **굵게** · ==강조== · __밑줄__
 */
(() => {
  "use strict";
  const EXPLAIN_STORE = "math3.explain.v1";   // { 질문id: { level: ok|half|no, text } }
  const $ = (s, el = document) => el.querySelector(s);
  const view = $("#view");
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch { /* 저장 불가 */ } },
    del(k) { try { localStorage.removeItem(k); } catch { /* */ } },
  };
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const tex = (t, display = false) => (window.katex
    ? katex.renderToString(t, { displayMode: display, throwOnError: false, output: "html" })
    : esc(display ? `$$${t}$$` : `$${t}$`));
  // 수식을 먼저 빼 두고(KaTeX), 나머지에 굵게 · 강조 표기를 입힌다
  const fmt = (s) => {
    const math = [];
    const keep = String(s ?? "").replace(/\\\$/g, "\u0001")
      .replace(/\$\$([\s\S]+?)\$\$|\$([^$]+?)\$/g, (m, d, i) => {
        math.push(d !== undefined ? `<span class="mdisp">${tex(d, true)}</span>` : tex(i));
        return `\u0000${math.length - 1}\u0000`;
      });
    return esc(keep)
      .replace(/\*\*(.+?)\*\*/g, "<b>$1</b>")
      .replace(/==(.+?)==/g, "<mark>$1</mark>")
      .replace(/__(.+?)__/g, "<u>$1</u>")
      .replace(/\n/g, "<br>")
      .replace(/\u0001/g, "$")
      .replace(/\u0000(\d+)\u0000/g, (m, k) => math[Number(k)]);
  };
  const paras = (arr) => [].concat(arr || []).map((t) => (/^\$\$[\s\S]*\$\$$/.test(t.trim()) ? fmt(t) : `<p>${fmt(t)}</p>`)).join("");
  const feat = (k) => ((window.SITE_CONFIG || {}).features || {})[k] !== false;
  const cssVar = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();

  // ---------- 데이터 ----------
  let index = null;
  let bundle = null;
  const unitCache = new Map();
  async function getJSON(url) {
    const r = await fetch(url, { cache: "no-cache" });
    if (!r.ok) throw new Error(`${url} ${r.status}`);
    return r.json();
  }
  async function loadIndex() {
    if (!index) index = bundle ? bundle.index : await getJSON("data/index.json");
    return index;
  }
  async function loadUnit(id) {
    if (bundle) {
      if (!bundle.units[id]) throw new Error(`단원 없음: ${id}`);
      return bundle.units[id];
    }
    if (!unitCache.has(id)) {
      const u = await getJSON(`data/units/${encodeURIComponent(id)}.json`);
      const fast = await getJSON(`data/fast/${encodeURIComponent(id)}.json`).catch(() => null);
      if (fast) u.fast = fast;
      unitCache.set(id, u);
    }
    return unitCache.get(id);
  }
  // 준비 단계 카드 (data/prep.json)
  let prep = null;
  async function loadPrep() {
    if (!prep) prep = bundle ? (bundle.prep || { cards: [] }) : await getJSON("data/prep.json").catch(() => ({ cards: [] }));
    return prep;
  }
  const PREP_STORE = "math3.prep.v1";   // { 카드id: 확인 문제를 다 펼쳐 본 날 }
  const prepSeen = (() => {
    let d = {};
    try { d = JSON.parse(store.get(PREP_STORE) || "{}") || {}; } catch { d = {}; }
    return { get: (id) => d[id], put(id) { d[id] = new Date().toISOString().slice(0, 10); store.set(PREP_STORE, JSON.stringify(d)); } };
  })();
  const allUnits = (idx) => idx.chapters.flatMap((ch) => ch.units.map((u) => ({ ...u, chapter: ch })));

  // ---------- 설명 기록 (이 기기) ----------
  const explained = (() => {
    let d = {};
    try { d = JSON.parse(store.get(EXPLAIN_STORE) || "{}") || {}; } catch { d = {}; }
    return {
      get: (id) => d[id],
      put(id, patch) { d[id] = { ...(d[id] || {}), ...patch }; store.set(EXPLAIN_STORE, JSON.stringify(d)); },
    };
  })();

  // ---------- 잠금 (암호화된 내용) ----------
  const KEY_STORE = "math3.key.v1";
  const b64 = (t) => Uint8Array.from(atob(t), (c) => c.charCodeAt(0));
  const b64e = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  let enc = null;
  async function deriveKey(password, salt, iter) {
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter },
      base, { name: "AES-GCM", length: 256 }, true, ["decrypt"]);
  }
  async function decryptWith(key) {
    let buf = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64(enc.iv) }, key, b64(enc.ct));
    if (enc.z === "gzip") {
      const ds = new Blob([buf]).stream().pipeThrough(new DecompressionStream("gzip"));
      buf = await new Response(ds).arrayBuffer();
    }
    return JSON.parse(new TextDecoder().decode(buf));
  }
  async function tryStoredKey() {
    const raw = store.get(KEY_STORE);
    if (!raw) return false;
    try {
      const s = JSON.parse(raw);
      if (s.salt !== enc.salt || s.iter !== enc.iter) return false;
      const key = await crypto.subtle.importKey("raw", b64(s.key), "AES-GCM", false, ["decrypt"]);
      bundle = await decryptWith(key);
      return true;
    } catch { store.del(KEY_STORE); return false; }
  }
  function showLock(msg) {
    $("#app").hidden = true;
    $("#lock").hidden = false;
    $("#lockMsg").textContent = msg || "";
    $("#pw").focus();
  }
  async function unlock(e) {
    e.preventDefault();
    const btn = $("#unlockBtn");
    btn.disabled = true; btn.textContent = "여는 중…";
    try {
      const key = await deriveKey($("#pw").value, b64(enc.salt), enc.iter);
      bundle = await decryptWith(key);
      if ($("#remember").checked) {
        const raw = await crypto.subtle.exportKey("raw", key);
        store.set(KEY_STORE, JSON.stringify({ salt: enc.salt, iter: enc.iter, key: b64e(raw) }));
      }
      $("#pw").value = "";
      start();
    } catch {
      showLock("비밀번호가 맞지 않습니다.");
    } finally {
      btn.disabled = false; btn.textContent = "열기";
    }
  }
  function lockNow() { store.del(KEY_STORE); bundle = null; index = null; showLock(""); }

  // ---------- 난이도 기록 · 질문하기 (01_ENG1~3 과 같은 설문지) ----------
  const TEST_MODE = /^(localhost|127\.0\.0\.1|\[::1\]|)$/.test(location.hostname) || /[?&]test\b/.test(location.search);
  const DEVICE_STORE = "math3.device";
  let dev = store.get(DEVICE_STORE);
  if (!dev) { dev = Math.random().toString(36).slice(2, 10); store.set(DEVICE_STORE, dev); }
  function sendRating(cat, item, kind, value) {
    const c = (window.SITE_CONFIG || {}).rating;
    if (!c?.url) return;
    // 로컬 미리보기·테스트(localhost, 파일, ?test)에서는 설문지로 보내지 않는다 (실제 기록 시트에 테스트 값이 쌓이지 않게)
    if (TEST_MODE) { console.info("[test] 기록 전송 생략", cat, item, kind, value); return; }
    const f = c.fields;
    const body = new URLSearchParams();
    body.set(f.cat, cat); body.set(f.item, item); body.set(f.kind, kind); body.set(f.value, value); body.set(f.device, dev);
    fetch(c.url, { method: "POST", mode: "no-cors", body }).catch(() => {});
  }
  function feedbackUrl(ref) {
    const f = (window.SITE_CONFIG || {}).feedback || {};
    if (!f.url) return "";
    const q = new URLSearchParams({ usp: "pp_url" });
    if (f.prefill?.category) q.set(f.prefill.category, f.categoryValue || "확률과 통계");
    if (f.prefill?.ref && ref) q.set(f.prefill.ref, ref);
    return `${f.url}?${q}`;
  }
  const rateBar = (cat, item, opts = ["이해됨:이해됐어요", "헷갈림:아직 헷갈려요", "설명 더:설명 더 ＋"]) =>
    `<div class="rate" data-cat="${esc(cat)}" data-item="${esc(item)}"><span class="lbl">이 설명은</span>
      ${opts.map((o) => { const [v, l] = o.split(":"); return `<button type="button" data-v="${esc(v)}">${esc(l)}</button>`; }).join("")}
      <span class="sent" hidden>✓ 전달됨</span></div>`;

  // ---------- 홈 ----------
  function unitProgress(u) {
    const ids = (u.explainIds || []);
    return ids.filter((id) => explained.get(id)?.level === "ok").length;
  }
  async function renderHome(idx) {
    const units = allUnits(idx);
    const ready = units.filter((u) => u.status === "ready");
    // 홈의 진행 막대: 설명해 보기 질문 중 '설명할 수 있다' 개수
    for (const u of ready) {
      const full = await loadUnit(u.id);
      u.explainIds = (full.explain || []).map((e) => e.id);
    }
    const pc = (await loadPrep()).cards || [];
    let due = 0;
    if (feat("fastTrack")) {
      const all = [];
      for (const u of ready) all.push(...srCards((await loadUnit(u.id)).fast));
      due = reviewQueue(all).length;
    }
    view.innerHTML = `
      <section class="hero">
        <h2 style="margin:0">확률과 통계 개념 노트</h2>
        <p class="muted small">문제 풀이 요령이 아니라, 공식이 왜 그렇게 생겼는지를 내 말로 설명할 수 있게 만드는 노트입니다.</p>
      </section>
      <div class="card how small">
        <b>단원마다 7단계</b>
        <ol class="flow">${TABS.map((t) => `<li>${t.icon} ${esc(t.label)}</li>`).join("")}</ol>
        <span class="muted">마지막에 '설명해 보기'에서 친구에게 설명하듯 적어 보고, 모범 설명과 비교합니다.</span>
      </div>
      ${due ? `<a class="card review-cta" href="#/review"><b>⚡ 오늘의 즉시 떠올리기 ${due}장</b><span class="small muted">복습할 차례인 카드 + 새 카드 ${NEW_PER_DAY}장. 하루 5분.</span></a>` : ""}
      ${idx.chapters.map((ch) => `<div class="group-title">${esc(ch.no)}. ${esc(ch.title)}</div>
        ${prepRow(pc.filter((c) => c.chapter === ch.id))}
        <div class="cat-list">${ch.units.map((x) => unitRow(units.find((u) => u.id === x.id))).join("")}</div>`).join("")}`;
  }
  function prepRow(cards) {
    if (!cards.length) return "";
    return `<div class="prep-row"><span class="prep-lbl">준비 단계 · 먼저 배운 개념</span>
      ${cards.map((c) => `<a class="prep-chip${prepSeen.get(c.id) ? " done" : ""}" href="#/p/${esc(c.id)}">${prepSeen.get(c.id) ? "✓ " : ""}${esc(c.title)}<small>${esc(c.grade || "")}</small></a>`).join("")}</div>`;
  }
  function unitRow(u) {
    if (u.status !== "ready") {
      return `<div class="cat planned"><div class="cat-head"><span class="cat-title">${esc(u.title)}</span><span class="pill gray">준비 중</span></div>
        <div class="cat-sub">${esc(u.subtitle || "")}</div></div>`;
    }
    const n = u.explainIds.length;
    const done = unitProgress(u);
    return `<a class="cat" href="#/u/${esc(u.id)}">
      <div class="cat-head"><span class="cat-title">${esc(u.title)}</span>${done === n && n ? `<span class="pill good">설명 완료</span>` : ""}</div>
      <div class="cat-sub">${esc(u.subtitle || "")}</div>
      <div class="bar"><span style="width:${n ? Math.round((done / n) * 100) : 0}%"></span></div>
      <div class="cat-sub">개념 ${u.counts.roots} · 흔들리는 지점 ${u.counts.pitfalls} · 설명해 보기 ${done}/${n}</div></a>`;
  }

  // ---------- 단원 ----------
  const TABS = [
    { id: "why", label: "왜 배우나", short: "왜?", icon: "🤔" },
    { id: "history", label: "누가 왜 만들었나", short: "역사", icon: "📜", feat: "history" },
    { id: "uses", label: "지금 어디에 쓰이나", short: "쓰임", icon: "🌍" },
    { id: "roots", label: "개념의 뿌리", short: "개념", icon: "🌱" },
    { id: "pitfalls", label: "자주 흔들리는 지점", short: "함정", icon: "⚠️" },
    { id: "explain", label: "설명해 보기", short: "설명", icon: "🗣️" },
    { id: "map", label: "개념 지도", short: "지도", icon: "🗺️" },
    { id: "fast", label: "빠른 풀이", short: "빠른 풀이", icon: "⚡", feat: "fastTrack" },
  ];
  const tabsFor = (u) => TABS.filter((t) => (t.id !== "history" || u.history) && (t.id !== "fast" || u.fast) && (!t.feat || feat(t.feat)));

  async function renderUnit(id, tab) {
    const idx = await loadIndex();
    const units = allUnits(idx);
    const meta = units.find((x) => x.id === id);
    const u = await loadUnit(id);
    const tabs = tabsFor(u);
    redraw.clear();
    if (!tabs.some((t) => t.id === tab)) tab = tabs[0].id;
    const ti = tabs.findIndex((t) => t.id === tab);
    view.innerHTML = `
      <a class="crumb" href="#/">← 전체 단원</a>
      <div class="cat-top"><div class="muted small">${esc(meta?.chapter.no || "")}. ${esc(meta?.chapter.title || "")}</div>
        <h2>${esc(u.title)}</h2><div class="one-line">${fmt(u.oneLine)}</div></div>
      <div class="tabs" role="tablist">${tabs.map((t, k) => `<button role="tab" aria-selected="${t.id === tab}" data-tab="${t.id}"><span class="tn">${k + 1}</span>${esc(t.short)}</button>`).join("")}</div>
      <h3 class="tab-h">${tabs[ti].icon} ${esc(tabs[ti].label)}</h3>
      <div id="tabBody"></div>
      <div class="pager">
        ${ti > 0 ? `<a class="btn ghost" href="#/u/${esc(id)}/${tabs[ti - 1].id}">← ${esc(tabs[ti - 1].label)}</a>` : "<span></span>"}
        ${ti < tabs.length - 1 ? `<a class="btn" href="#/u/${esc(id)}/${tabs[ti + 1].id}">${esc(tabs[ti + 1].label)} →</a>` : nextUnitBtn(units, id)}
      </div>`;
    view.querySelectorAll("[data-tab]").forEach((b) => b.addEventListener("click", () => { location.hash = `#/u/${id}/${b.dataset.tab}`; }));
    const sel = view.querySelector(".tabs [aria-selected=true]");
    if (sel) sel.scrollIntoView({ block: "nearest", inline: "center" });
    const body = $("#tabBody");
    if (tab === "why") {
      const pcs = ((await loadPrep()).cards || []).filter((c) => (c.units || []).includes(id));
      if (pcs.length) body.insertAdjacentHTML("beforebegin", `<div class="prep-hint small">🧩 먼저 확인할 개념: ${pcs.map((c) => `<a href="#/p/${esc(c.id)}">${esc(c.title)}</a>`).join(" · ")}</div>`);
    }
    ({ why: tabWhy, history: tabHistory, uses: tabUses, roots: tabRoots, pitfalls: tabPitfalls, explain: tabExplain, map: tabMap, fast: tabFast })[tab](u, body);
  }
  function nextUnitBtn(units, id) {
    const i = units.findIndex((x) => x.id === id);
    const n = units.slice(i + 1).find((x) => x.status === "ready");
    return n ? `<a class="btn" href="#/u/${esc(n.id)}">다음 단원: ${esc(n.title)} →</a>` : `<a class="btn" href="#/">전체 단원으로</a>`;
  }

  function tabWhy(u, body) {
    const w = u.why;
    body.innerHTML = `<article class="card hook-card"><div class="hook">${fmt(w.hook)}</div></article>
      <article class="card sec"><div class="body">${paras(w.body)}</div>
      ${w.question ? `<div class="tip">✍️ ${fmt(w.question)}</div>` : ""}</article>`;
  }
  function tabHistory(u, body) {
    const h = u.history;
    body.innerHTML = `${h.people?.length ? `<div class="people">${h.people.map((p) => `<div class="person">
        <div class="p-name">${esc(p.name)}</div><div class="p-years muted small">${esc(p.years || "")}</div>
        <div class="p-role small">${fmt(p.role)}</div></div>`).join("")}</div>` : ""}
      <article class="card sec"><div class="body">${paras(h.story)}</div>
      ${h.takeaway ? `<div class="tip">💡 ${fmt(h.takeaway)}</div>` : ""}</article>`;
  }
  function tabUses(u, body) {
    body.innerHTML = u.uses.map((x) => `<article class="card sec use">
        <h3>${x.icon ? `${x.icon} ` : ""}${fmt(x.title)}</h3><div class="body">${paras(x.body)}</div>
      </article>`).join("");
  }
  function tableHtml(t) {
    return `<div class="tbl-wrap"><table><thead><tr>${t.head.map((h) => `<th>${fmt(h)}</th>`).join("")}</tr></thead>
      <tbody>${t.rows.map((r) => `<tr>${r.map((c) => `<td>${fmt(c)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
  }
  function tabRoots(u, body) {
    body.innerHTML = u.roots.map((r, k) => `<article class="card sec root" id="${esc(r.id)}">
        <div class="note-head"><span class="pill">개념 ${k + 1}</span>${r.tier === "deep" ? `<span class="pill fl">더 깊이</span>` : ""}</div>
        <h3>${fmt(r.heading)}</h3>
        <div class="body">${paras(r.body)}</div>
        ${r.formula ? `<div class="formula">${fmt(r.formula)}</div>` : ""}
        ${r.widget && feat("interactive") ? `<div class="wg" data-wg="${esc(r.widget.type)}" data-cfg="${esc(JSON.stringify(r.widget))}"></div>` : ""}
        ${r.table ? tableHtml(r.table) : ""}
        ${r.after?.length ? `<div class="body">${paras(r.after)}</div>` : ""}
        ${r.check ? `<div class="nsec"><div class="nlabel">⏱ 30초 확인</div><button type="button" class="drill-q">${fmt(r.check.q)}</button><span class="drill-a" hidden>${fmt(r.check.a)}</span></div>` : ""}
        ${r.tip ? `<div class="tip">${fmt(r.tip)}</div>` : ""}
        ${rateBar(u.id, r.id)}
      </article>`).join("");
    body.querySelectorAll(".wg").forEach((el) => {
      const fn = WIDGETS[el.dataset.wg];
      if (fn) { try { fn(el, JSON.parse(el.dataset.cfg)); } catch (e) { el.textContent = `그래프 오류: ${e.message}`; } }
    });
  }
  function tabPitfalls(u, body) {
    body.innerHTML = `<p class="small muted" style="margin:8px 0 0">왼쪽 생각이 왜 그럴듯해 보이는지, 어디서 어긋나는지를 보세요. 틀린 생각에도 이유가 있습니다.</p>`
      + u.pitfalls.map((p) => `<article class="card pit">
        <div class="pit-wrong"><span class="tag tag-no">흔한 생각</span> ${fmt(p.wrong)}</div>
        <div class="pit-right"><span class="tag tag-ok">바로잡기</span> ${fmt(p.right)}</div>
        <div class="body small">${paras(p.why)}</div>
        ${p.fix ? `<div class="tip">🧷 기억법: ${fmt(p.fix)}</div>` : ""}
        ${rateBar(u.id, p.id)}
      </article>`).join("");
  }
  const LEVELS = [["ok", "설명할 수 있다"], ["half", "반쯤"], ["no", "아직 못 하겠다"]];
  function tabExplain(u, body) {
    body.innerHTML = `<p class="small muted" style="margin:8px 0 0">공식을 모르는 친구에게 말로 설명한다고 생각하고 적어 보세요. 다 적은 뒤에 '비교하기'를 누르면 꼭 들어가야 할 내용과 모범 설명이 나옵니다.</p>`
      + u.explain.map((e, k) => {
        const s = explained.get(e.id) || {};
        return `<article class="card ex-q" data-id="${esc(e.id)}">
          <div class="q-meta"><span class="pill">설명 ${k + 1}</span>${e.tier === "deep" ? `<span class="pill fl">더 깊이</span>` : ""}
            ${s.level ? `<span class="pill ${s.level === "ok" ? "good" : s.level === "half" ? "student" : "bad"}">${LEVELS.find((l) => l[0] === s.level)[1]}</span>` : ""}</div>
          <div class="q-text">${fmt(e.q)}</div>
          ${e.hint ? `<details class="hint"><summary>힌트</summary><div class="small">${fmt(e.hint)}</div></details>` : ""}
          <textarea class="w-input" rows="4" placeholder="내 말로 설명해 보기 (수식은 2^0 처럼 써도 됩니다)">${esc(s.text || "")}</textarea>
          <button type="button" class="btn ghost small cmp" style="margin-top:8px">비교하기</button>
          <div class="cmp-body" hidden>
            <div class="nlabel" style="margin-top:12px">꼭 들어가야 할 내용 (내 설명에 있으면 체크)</div>
            <ul class="pts-check">${e.points.map((pt, j) => `<li><label><input type="checkbox" data-j="${j}"> <span>${fmt(pt)}</span></label></li>`).join("")}</ul>
            <div class="nlabel">모범 설명</div>
            <div class="model">${paras(e.model)}</div>
            <div class="self"><span class="small muted">나는 지금</span>${LEVELS.map(([v, l]) => `<button type="button" class="btn ghost small lv${s.level === v ? " on" : ""}" data-v="${v}">${l}</button>`).join("")}</div>
            ${feat("sendExplain") ? `<button type="button" class="linkish send">내 설명을 선생님께 보내기</button><span class="small sent-ok" hidden>✓ 보냈어요</span>` : ""}
          </div>
        </article>`;
      }).join("");
    body.querySelectorAll(".ex-q").forEach((card) => {
      const id = card.dataset.id;
      const ta = $("textarea", card);
      ta.addEventListener("input", () => explained.put(id, { text: ta.value }));
      $(".cmp", card).addEventListener("click", (ev) => { $(".cmp-body", card).hidden = false; ev.target.remove(); });
      card.querySelectorAll(".lv").forEach((b) => b.addEventListener("click", () => {
        explained.put(id, { level: b.dataset.v });
        card.querySelectorAll(".lv").forEach((x) => x.classList.toggle("on", x === b));
        const got = [...card.querySelectorAll(".pts-check input")].filter((c) => c.checked).length;
        sendRating(u.id, id, "설명", `${b.dataset.v} (${got}/${card.querySelectorAll(".pts-check input").length})`);
      }));
      const send = $(".send", card);
      if (send) send.addEventListener("click", () => {
        const t = ta.value.trim();
        if (!t) { ta.focus(); return; }
        sendRating(u.id, id, "설명글", t.slice(0, 1500));
        send.hidden = true; $(".sent-ok", card).hidden = false;
      });
    });
  }
  // 개념 지도: 노드는 HTML(수식 가능), 선은 그 아래 SVG. x 는 가로 % (중심), row 는 줄 번호.
  function tabMap(u, body) {
    const m = u.map;
    const ROW = 92;
    const rows = Math.max(...m.nodes.map((n) => n.row)) + 1;
    const H = rows * ROW;
    const pos = Object.fromEntries(m.nodes.map((n) => [n.id, { x: n.x, y: n.row * ROW + ROW / 2 }]));
    const kinds = { prev: "이미 배운 것", core: "이 단원", next: "앞으로 이어지는 곳" };
    body.innerHTML = `${m.intro ? `<p class="small muted" style="margin:8px 0 0">${fmt(m.intro)}</p>` : ""}
      <div class="legend small">${Object.entries(kinds).map(([k, l]) => `<span><i class="dot ${k}"></i>${l}</span>`).join("")}</div>
      <div class="cmap" style="height:${H}px">
        <svg class="cmap-lines" aria-hidden="true"></svg>
        ${(m.edges || []).filter((e) => e[2]).map(([a, b, l]) => {
          const p = pos[a], q = pos[b];
          return `<span class="cmap-el" style="left:${(p.x + q.x) / 2}%;top:${(p.y + q.y) / 2}px">${fmt(l)}</span>`;
        }).join("")}
        ${m.nodes.map((n) => `<button type="button" class="cnode ${n.kind}" data-n="${esc(n.id)}" style="left:${n.x}%;top:${n.row * ROW + ROW / 2}px">
          <span class="cl">${fmt(n.label)}</span>${n.sub ? `<span class="cs">${fmt(n.sub)}</span>` : ""}</button>`).join("")}
      </div>
      <div id="nodeInfo" class="card small muted">노드를 누르면 설명이 나옵니다.</div>
      ${m.summary ? `<article class="card sec"><div class="nlabel">한 장 요약</div><div class="body">${paras(m.summary)}</div></article>` : ""}`;
    // 선은 실제 픽셀 좌표로 그린다 (화살촉이 찌그러지지 않게). 화면 폭이 바뀌면 다시 그린다.
    const svg = $(".cmap-lines", body);
    const drawLines = () => {
      if (!svg.isConnected) { redraw.delete(drawLines); return; }
      const W = svg.parentElement.clientWidth;
      svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
      const hl = new Set([...svg.querySelectorAll("line.hl")].map((l) => l.dataset.e));
      svg.innerHTML = `<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerUnits="userSpaceOnUse" markerWidth="9" markerHeight="9" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" style="fill:var(--muted)"/></marker></defs>`
        + (m.edges || []).map(([a, b]) => {
          const p = pos[a], q = pos[b];
          const x1 = (p.x / 100) * W, x2 = (q.x / 100) * W;
          // 노드 위·아래 가장자리에서 끝나도록 줄인다 (노드 높이 약 54px)
          const s = Math.sign(q.y - p.y) * 28;
          const e = `${a}|${b}`;
          return `<line class="${hl.has(e) ? "hl" : ""}" data-e="${esc(e)}" x1="${x1}" y1="${p.y + s}" x2="${x2}" y2="${q.y - s}" marker-end="url(#ah)"/>`;
        }).join("");
    };
    drawLines();
    redraw.add(drawLines);
    const info = $("#nodeInfo");
    body.querySelectorAll(".cnode").forEach((b) => b.addEventListener("click", () => {
      const n = m.nodes.find((x) => x.id === b.dataset.n);
      body.querySelectorAll(".cnode").forEach((x) => x.classList.toggle("sel", x === b));
      body.querySelectorAll(".cmap-lines line").forEach((ln) => ln.classList.toggle("hl", ln.dataset.e.split("|").includes(n.id)));
      const goto = n.unit && n.unit !== u.id ? `<a class="btn small" style="margin-top:8px" href="#/u/${esc(n.unit)}">${esc(n.unitLabel || "그 단원으로")} →</a>` : "";
      const pv = n.prep ? `<a class="btn ghost small" style="margin-top:8px" href="#/p/${esc(n.prep)}">준비 개념 다시 보기 →</a>` : "";
      const root = n.root ? `<a class="btn ghost small" style="margin-top:8px" href="#/u/${esc(u.id)}/roots" data-scroll="${esc(n.root)}">개념 설명 보기 →</a>` : "";
      info.classList.remove("muted");
      info.innerHTML = `<b>${fmt(n.label)}</b> <span class="pill ${n.kind === "core" ? "" : "gray"}">${kinds[n.kind]}</span><div style="margin-top:6px">${fmt(n.desc || "")}</div>${root} ${pv} ${goto}`;
    }));
  }

  // ---------- 빠른 풀이 ----------
  // 간격 반복 (라이트너 상자): 맞히면 다음 상자(1→2→4→7→15일 뒤), 틀리면 상자 0 (오늘 다시)
  const SR_STORE = "math3.sr.v1";            // { 카드id: { box, due:"YYYY-MM-DD" } }
  const TIMED_STORE = "math3.timed.v1";      // { 문제id: { ok, sec, tag, at, tries } }
  const SR_DAYS = [0, 1, 2, 4, 7, 15];
  const today = () => new Date().toISOString().slice(0, 10);
  const addDays = (n) => { const d = new Date(); d.setDate(d.getDate() + n); return d.toISOString().slice(0, 10); };
  const jsonStore = (key) => {
    let d = {};
    try { d = JSON.parse(store.get(key) || "{}") || {}; } catch { d = {}; }
    return { get: (id) => d[id], put(id, v) { d[id] = v; store.set(key, JSON.stringify(d)); }, all: () => d };
  };
  const sr = jsonStore(SR_STORE);
  const timed = jsonStore(TIMED_STORE);
  // 즉시 떠올리기 카드 = recall + 첫 수(cue → move)
  const srCards = (f) => !f ? [] : [
    ...(f.recall || []).map((c) => ({ id: c.id, q: c.q, a: c.a, kind: "공식" })),
    ...(f.firstMoves || []).map((c) => ({ id: c.id, q: `이 조건이 보이면 첫 줄은? — ${c.cue}`, a: c.move, kind: "첫 수" })),
  ];
  const srDue = (f) => srCards(f).filter((c) => { const s0 = sr.get(c.id); return !s0 || s0.due <= today(); });
  // 전체 복습은 하루에 새 카드를 NEW_PER_DAY 장까지만 섞는다 (첫날 수백 장이 쏟아지지 않게)
  const NEW_PER_DAY = 15;
  const reviewQueue = (cards) => {
    const seen = cards.filter((c) => sr.get(c.id) && sr.get(c.id).due <= today());
    const fresh = cards.filter((c) => !sr.get(c.id)).slice(0, NEW_PER_DAY);
    return [...seen, ...fresh];
  };
  function srGrade(id, ok) {
    const s0 = sr.get(id) || { box: 0 };
    const box = ok ? Math.min((s0.box || 0) + 1, SR_DAYS.length - 1) : 0;
    sr.put(id, { box, due: addDays(SR_DAYS[box]) });
  }
  // 카드 넘기기 화면 (단원 하나 또는 전체 복습)
  function srDeck(el, cards, onDone) {
    let k = 0, okN = 0;
    const show = () => {
      if (k >= cards.length) {
        el.innerHTML = `<div class="card sr-done"><b>오늘 볼 카드를 다 봤습니다.</b><div class="small muted" style="margin-top:4px">${cards.length}장 중 ${okN}장 바로 떠올림. 모른 카드는 오늘 안에 다시 나옵니다.</div>
          ${cards.length - okN ? `<button type="button" class="btn small" style="margin-top:10px" data-again>모른 카드 다시 보기</button>` : ""}</div>`;
        const ag = el.querySelector("[data-again]");
        if (ag) ag.addEventListener("click", () => srDeck(el, cards.filter((c) => sr.get(c.id)?.box === 0), onDone));
        if (onDone) onDone();
        return;
      }
      const c = cards[k];
      el.innerHTML = `<div class="card sr-card">
        <div class="q-meta"><span class="pill">${esc(c.kind)}</span>${c.unitTitle ? `<span class="pill gray">${esc(c.unitTitle)}</span>` : ""}<span class="small muted" style="margin-left:auto">${k + 1} / ${cards.length}</span></div>
        <div class="sr-q">${fmt(c.q)}</div>
        <button type="button" class="btn ghost" style="width:100%" data-flip>머릿속으로 떠올린 뒤 → 답 보기</button>
        <div class="sr-a" hidden><div class="model">${fmt(c.a)}</div>
          <div class="self"><button type="button" class="btn small" data-ok="1">바로 떠올랐다</button><button type="button" class="btn ghost small" data-ok="0">못 떠올렸다</button></div></div>
      </div>`;
      el.querySelector("[data-flip]").addEventListener("click", (e) => { e.target.remove(); el.querySelector(".sr-a").hidden = false; });
      el.querySelectorAll("[data-ok]").forEach((b) => b.addEventListener("click", () => {
        const ok = b.dataset.ok === "1"; if (ok) okN += 1;
        srGrade(c.id, ok); k += 1; show();
      }));
    };
    show();
  }
  const SLOW_TAGS = ["첫 수 막힘", "계산", "실수", "개념"];
  const FAST_SUB = [["moves", "첫 수"], ["short", "지름길"], ["recall", "즉시 떠올리기"], ["timed", "시간 재기"]];
  let fastSub = "moves", fastUnit = "";
  function tabFast(u, body) {
    const f = u.fast;
    if (u.id !== fastUnit) { fastSub = "moves"; fastUnit = u.id; }
    const dueN = srDue(f).length;
    const tdone = (f.timed || []).filter((t) => timed.get(t.id)).length;
    body.innerHTML = `<p class="small muted" style="margin:8px 0 0">개념을 다 이해한 다음, 시험 시간에 덜 헤매도록 정리한 곳입니다. 많이 푸는 대신 <b>첫 줄을 바로 떠올리는 것</b>을 목표로 합니다.</p>
      <div class="seg fast-seg">${FAST_SUB.map(([k, l]) => `<button type="button" data-sub="${k}" class="${k === fastSub ? "on" : ""}">${l}${k === "recall" && dueN ? ` <span class="badge">${dueN}</span>` : ""}${k === "timed" ? ` <small>${tdone}/${(f.timed || []).length}</small>` : ""}</button>`).join("")}</div>
      <div id="fastBody"></div>`;
    body.querySelectorAll("[data-sub]").forEach((b) => b.addEventListener("click", () => { fastSub = b.dataset.sub; tabFast(u, body); }));
    const fb = $("#fastBody", body);
    if (fastSub === "moves") {
      fb.innerHTML = `<p class="small muted">왼쪽 조건을 보고 첫 줄을 먼저 떠올린 뒤 눌러 확인하세요. 이 카드들은 '즉시 떠올리기'에도 섞여 나옵니다.</p>
        <ol class="moves">${(f.firstMoves || []).map((m) => `<li class="card move">
          <div class="mv-cue">${fmt(m.cue)}</div>
          <button type="button" class="drill-q">첫 줄은?</button>
          <div class="drill-a" hidden><div class="mv-move">→ ${fmt(m.move)}</div>${m.why ? `<div class="small muted">왜: ${fmt(m.why)}</div>` : ""}${m.ex ? `<div class="small mv-ex">예: ${fmt(m.ex)}</div>` : ""}</div>
        </li>`).join("")}</ol>`;
    } else if (fastSub === "short") {
      fb.innerHTML = (f.shortcuts || []).map((c) => `<article class="card sec">
          <div class="note-head"><span class="pill">지름길</span></div>
          <h3>${fmt(c.title)}</h3>
          <div class="body">${paras(c.how)}</div>
          ${c.why ? `<div class="tip">🔎 왜 되나: ${fmt(c.why)}</div>` : ""}
          ${c.ex ? `<div class="nsec"><div class="nlabel">예</div><div class="body">${paras(c.ex)}</div></div>` : ""}
          ${c.warn ? `<div class="notice small" style="margin-top:10px">⚠️ ${fmt(c.warn)}</div>` : ""}
          ${rateBar(u.id, c.id)}
        </article>`).join("");
    } else if (fastSub === "recall") {
      const due = srDue(f);
      fb.innerHTML = `<p class="small muted">맞히면 1일 → 2일 → 4일 → 7일 → 15일 간격으로 다시 나오고, 못 떠올리면 오늘 다시 나옵니다. 이 기기에만 저장됩니다.</p><div id="deck"></div>
        <details class="more"><summary>카드 전체 목록 (${srCards(f).length}장)</summary><ul class="nlist" style="margin-top:8px">${srCards(f).map((c) => `<li>${fmt(c.q)} <span class="muted">→ ${fmt(c.a)}</span></li>`).join("")}</ul></details>`;
      if (due.length) srDeck($("#deck", fb), due, null);
      else $("#deck", fb).innerHTML = `<div class="card small">오늘 볼 카드가 없습니다. 다음 복습일에 다시 나옵니다. 🎉</div>`;
    } else {
      renderTimed(u, fb);
    }
  }
  let tTimer = null;
  function renderTimed(u, fb) {
    const list = u.fast.timed || [];
    const rows = list.map((t) => timed.get(t.id)).filter(Boolean);
    const tags = {};
    rows.forEach((r) => { if (r.tag) tags[r.tag] = (tags[r.tag] || 0) + 1; });
    fb.innerHTML = `<p class="small muted">시작을 누르면 시간이 갑니다. 목표 시간 안에 첫 줄을 쓰고 답을 고르세요. 틀렸거나 느렸다면 이유를 하나 고르세요. 그 이유가 다음에 무엇을 연습할지 알려 줍니다.</p>
      ${Object.keys(tags).length ? `<div class="card small"><b>내 느린 이유</b> ${Object.entries(tags).map(([k, v]) => `<span class="pill gray">${esc(k)} ${v}</span>`).join(" ")}
        <div class="muted" style="margin-top:4px">${tags["첫 수 막힘"] ? "첫 수가 막힌다면 '첫 수' 카드를 즉시 떠올리기로 더 돌리세요. " : ""}${tags["개념"] ? "개념 때문이라면 '개념의 뿌리'와 '설명해 보기'로 돌아가세요. " : ""}${tags["계산"] || tags["실수"] ? "계산·실수는 '지름길'의 검산 방법(특수값 대입)을 써 보세요." : ""}</div></div>` : ""}
      ${list.map((t, i) => {
        const r = timed.get(t.id);
        return `<article class="card tq" data-id="${esc(t.id)}">
          <div class="q-meta"><span class="pill">문제 ${i + 1}</span><span class="pill gray">목표 ${t.sec}초</span>
            ${r ? `<span class="pill ${r.ok ? "good" : "bad"}">${r.ok ? "맞음" : "틀림"} · ${r.sec}초${r.tag ? ` · ${esc(r.tag)}` : ""}</span>` : ""}
            <span class="timer-s" hidden>0초</span></div>
          <div class="q-text">${fmt(t.q)}</div>
          <button type="button" class="btn small t-start">시작</button>
          <div class="t-body" hidden>
            <div class="choices">${t.choices.map((c, j) => `<button type="button" data-j="${j}"><span class="cn">${"①②③④⑤"[j]}</span><span>${fmt(c)}</span></button>`).join("")}</div>
            <div class="explain" hidden></div>
          </div>
        </article>`;
      }).join("")}`;
    fb.querySelectorAll(".tq").forEach((card) => {
      const t = list.find((x) => x.id === card.dataset.id);
      const tm = $(".timer-s", card);
      let t0 = 0;
      $(".t-start", card).addEventListener("click", (e) => {
        e.target.remove(); $(".t-body", card).hidden = false; tm.hidden = false;
        clearInterval(tTimer); t0 = Date.now();
        tTimer = setInterval(() => { const sec = Math.round((Date.now() - t0) / 1000); tm.textContent = `${sec}초`; tm.classList.toggle("over", sec > t.sec); }, 500);
      });
      card.querySelectorAll(".choices button").forEach((b) => b.addEventListener("click", () => {
        clearInterval(tTimer);
        const sec = Math.round((Date.now() - t0) / 1000), j = Number(b.dataset.j), ok = j === t.answer;
        card.querySelectorAll(".choices button").forEach((x, xi) => { x.disabled = true; if (xi === t.answer) x.classList.add("correct"); });
        if (!ok) b.classList.add("picked-wrong");
        const prev = timed.get(t.id);
        const rec = { ok, sec, tag: "", at: today(), tries: (prev?.tries || 0) + 1 };
        timed.put(t.id, rec);
        sendRating(u.id, t.id, "풀이", `${ok ? "정답" : "오답"}:${j + 1} (${sec}초/${t.sec}초)`);
        const slow = !ok || sec > t.sec;
        const ex = $(".explain", card);
        ex.hidden = false;
        ex.innerHTML = `<div class="verdict ${ok ? "ok" : "no"}">${ok ? "정답" : "오답"} · ${sec}초 ${sec > t.sec ? `(목표 ${t.sec}초 초과)` : `(목표 ${t.sec}초 안)`}</div>
          ${t.move ? `<div class="small"><b>첫 줄</b> ${fmt(t.move)}</div>` : ""}
          <div class="body">${paras(t.solution)}</div>
          ${slow ? `<div class="nlabel" style="margin-top:10px">느렸거나 틀린 이유는?</div><div class="self">${SLOW_TAGS.map((g) => `<button type="button" class="btn ghost small" data-tag="${esc(g)}">${esc(g)}</button>`).join("")}</div>` : ""}`;
        ex.querySelectorAll("[data-tag]").forEach((tb) => tb.addEventListener("click", () => {
          timed.put(t.id, { ...rec, tag: tb.dataset.tag });
          sendRating(u.id, t.id, "느린 이유", tb.dataset.tag);
          ex.querySelectorAll("[data-tag]").forEach((x) => { x.classList.toggle("on", x === tb); x.classList.toggle("lv", true); });
        }));
      }));
    });
  }
  async function renderReview() {
    const idx = await loadIndex();
    const cards = [];
    for (const m of allUnits(idx).filter((x) => x.status === "ready")) {
      const u = await loadUnit(m.id);
      srCards(u.fast).forEach((c) => cards.push({ ...c, unitTitle: u.title }));
    }
    const q = reviewQueue(cards);
    view.innerHTML = `<a class="crumb" href="#/">← 전체 단원</a><h2>⚡ 오늘의 즉시 떠올리기</h2>
      <p class="small muted">복습할 차례가 된 카드와, 아직 안 본 새 카드 ${NEW_PER_DAY}장까지를 모았습니다. 하루 5분이면 충분합니다. 단원별로 몰아서 보려면 각 단원의 '빠른 풀이 → 즉시 떠올리기'를 쓰세요.</p><div id="deck"></div>`;
    if (q.length) srDeck($("#deck"), q.sort(() => Math.random() - 0.5), null);
    else $("#deck").innerHTML = `<div class="card small">오늘 볼 카드가 없습니다. 🎉</div>`;
  }

  // ---------- 인터랙티브 그래프 ----------
  // 캔버스 좌표계: 수학 좌표 (x, y) → 화면. 색은 CSS 변수(밝은·어두운 화면)를 따른다.
  function makePlot(el, { xmin, xmax, ymin, ymax, ratio = 0.72, xstep = 1, ystep = 1, xlabels, ylabels }) {
    const cv = document.createElement("canvas");
    cv.className = "plot";
    el.appendChild(cv);
    const P = { xmin, xmax, ymin, ymax, cv };
    const fit = () => {
      const w = Math.min(innerW(cv.parentElement) || 320, 640);
      const h = Math.round(w * ratio);
      const dpr = window.devicePixelRatio || 1;
      cv.width = w * dpr; cv.height = h * dpr; cv.style.width = `${w}px`; cv.style.height = `${h}px`;
      P.w = w; P.h = h; P.ctx = cv.getContext("2d"); P.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    fit();
    P.X = (x) => ((x - P.xmin) / (P.xmax - P.xmin)) * P.w;
    P.Y = (y) => P.h - ((y - P.ymin) / (P.ymax - P.ymin)) * P.h;
    P.clear = () => {
      const c = P.ctx;
      c.clearRect(0, 0, P.w, P.h);
      c.lineWidth = 1; c.strokeStyle = cssVar("--line"); c.fillStyle = cssVar("--muted"); c.font = "11px Pretendard, sans-serif";
      for (let x = Math.ceil(P.xmin / xstep) * xstep; x <= P.xmax + 1e-9; x += xstep) {
        c.beginPath(); c.moveTo(P.X(x), 0); c.lineTo(P.X(x), P.h); c.stroke();
      }
      for (let y = Math.ceil(P.ymin / ystep) * ystep; y <= P.ymax + 1e-9; y += ystep) {
        c.beginPath(); c.moveTo(0, P.Y(y)); c.lineTo(P.w, P.Y(y)); c.stroke();
      }
      c.strokeStyle = cssVar("--muted"); c.lineWidth = 1.4;
      if (P.ymin <= 0 && P.ymax >= 0) { c.beginPath(); c.moveTo(0, P.Y(0)); c.lineTo(P.w, P.Y(0)); c.stroke(); }
      if (P.xmin <= 0 && P.xmax >= 0) { c.beginPath(); c.moveTo(P.X(0), 0); c.lineTo(P.X(0), P.h); c.stroke(); }
      const y0 = Math.min(Math.max(P.Y(0), 12), P.h - 4);
      const x0 = Math.min(Math.max(P.X(0), 2), P.w - 24);
      (xlabels || []).forEach((x) => c.fillText(String(x), P.X(x) + 2, y0 + (P.Y(0) > P.h - 14 ? -4 : 12)));
      (ylabels || []).forEach((y) => c.fillText(String(y), x0 + 3, P.Y(y) - 3));
    };
    P.fn = (f, color, width = 2.5, from = P.xmin, to = P.xmax) => {
      const c = P.ctx; c.strokeStyle = color; c.lineWidth = width; c.beginPath();
      let pen = false;
      const N = 400;
      for (let i = 0; i <= N; i++) {
        const x = from + ((to - from) * i) / N;
        const y = f(x);
        if (!Number.isFinite(y) || y > P.ymax + (P.ymax - P.ymin) || y < P.ymin - (P.ymax - P.ymin)) { pen = false; continue; }
        pen ? c.lineTo(P.X(x), P.Y(y)) : c.moveTo(P.X(x), P.Y(y));
        pen = true;
      }
      c.stroke();
    };
    P.hline = (y, color, dash = [5, 4]) => { const c = P.ctx; c.save(); c.setLineDash(dash); c.strokeStyle = color; c.lineWidth = 1.5; c.beginPath(); c.moveTo(0, P.Y(y)); c.lineTo(P.w, P.Y(y)); c.stroke(); c.restore(); };
    P.vline = (x, color, dash = [5, 4]) => { const c = P.ctx; c.save(); c.setLineDash(dash); c.strokeStyle = color; c.lineWidth = 1.5; c.beginPath(); c.moveTo(P.X(x), 0); c.lineTo(P.X(x), P.h); c.stroke(); c.restore(); };
    P.dot = (x, y, color, r = 5, label) => {
      const c = P.ctx; c.fillStyle = color; c.beginPath(); c.arc(P.X(x), P.Y(y), r, 0, Math.PI * 2); c.fill();
      if (label) { c.font = "600 12px Pretendard, sans-serif"; c.fillText(label, P.X(x) + 7, P.Y(y) - 7); }
    };
    P.text = (s, x, y, color, font = "600 12px Pretendard, sans-serif") => { const c = P.ctx; c.fillStyle = color; c.font = font; c.fillText(s, x, y); };
    return P;
  }
  // 슬라이더 한 줄: 라벨 · 값 표시
  function slider(el, { label, min, max, step, value, show = (v) => v }) {
    const row = document.createElement("label");
    row.className = "sl";
    row.innerHTML = `<span class="sl-l">${label}</span><input type="range" min="${min}" max="${max}" step="${step}" value="${value}"><span class="sl-v"></span>`;
    el.appendChild(row);
    const inp = $("input", row), out = $(".sl-v", row);
    const get = () => Number(inp.value);
    const upd = () => { out.innerHTML = show(get()); };
    upd();
    return { get, on(f) { inp.addEventListener("input", () => { upd(); f(); }); }, set(v) { inp.value = v; upd(); } };
  }
  function seg(el, opts, value) {
    const box = document.createElement("div");
    box.className = "seg";
    box.innerHTML = opts.map(([v, l]) => `<button type="button" data-v="${esc(v)}" class="${String(v) === String(value) ? "on" : ""}">${fmt(l)}</button>`).join("");
    el.appendChild(box);
    let cur = value, cb = () => {};
    box.querySelectorAll("button").forEach((b) => b.addEventListener("click", () => {
      cur = b.dataset.v; box.querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b)); cb();
    }));
    return { get: () => cur, on(f) { cb = f; } };
  }
  // 패딩을 뺀 안쪽 폭 (캔버스가 상자 밖으로 넘치지 않게)
  const innerW = (el) => { const cs = getComputedStyle(el); return el.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight); };
  const readout = (el) => { const d = document.createElement("div"); d.className = "ro"; el.appendChild(d); return d; };
  const wgHead = (el, title, hint) => { el.insertAdjacentHTML("beforeend", `<div class="wg-h">📈 ${fmt(title)}</div>${hint ? `<div class="wg-hint small muted">${fmt(hint)}</div>` : ""}`); };
  const num = (v, d = 4) => { const s = Number(v).toFixed(d).replace(/\.?0+$/, ""); return s === "-0" ? "0" : s; };
  const frac = (b, n) => (n >= 0 ? String(b ** n) : `\\frac{1}{${b ** -n}}`);
  const redraw = new Set();
  window.addEventListener("resize", () => redraw.forEach((f) => f()));

  // 정수 · 분수 꼴로 짧게 (좌표 표시용)
  const nf = (v) => num(Math.round(v * 100) / 100, 2);
  const signed = (v, d = 2) => (v >= 0 ? `+${num(v, d)}` : `-${num(-v, d)}`);
  // 선분 · 점선 · 화살표 (수학 좌표)
  const seg2 = (P, x1, y1, x2, y2, color, width = 2, dash = []) => {
    const c = P.ctx; c.save(); c.setLineDash(dash); c.strokeStyle = color; c.lineWidth = width;
    c.beginPath(); c.moveTo(P.X(x1), P.Y(y1)); c.lineTo(P.X(x2), P.Y(y2)); c.stroke(); c.restore();
  };
  const circ = (P, a, b, r, color, width = 2.5, fill) => {
    const c = P.ctx; const rx = (r / (P.xmax - P.xmin)) * P.w, ry = (r / (P.ymax - P.ymin)) * P.h;
    c.save(); c.beginPath(); c.ellipse(P.X(a), P.Y(b), rx, ry, 0, 0, Math.PI * 2);
    if (fill) { c.fillStyle = fill; c.fill(); }
    c.strokeStyle = color; c.lineWidth = width; c.stroke(); c.restore();
  };
  // 직선 ax + by + c = 0 을 화면 끝까지
  const lineABC = (P, a, b, c0, color, width = 2.5, dash = []) => {
    if (Math.abs(b) > 1e-9) seg2(P, P.xmin, -(a * P.xmin + c0) / b, P.xmax, -(a * P.xmax + c0) / b, color, width, dash);
    else seg2(P, -c0 / a, P.ymin, -c0 / a, P.ymax, color, width, dash);
  };
  const poly = (P, pts, stroke, fill) => {
    const c = P.ctx; c.save(); c.beginPath();
    pts.forEach(([x, y], i) => (i ? c.lineTo(P.X(x), P.Y(y)) : c.moveTo(P.X(x), P.Y(y))));
    c.closePath(); if (fill) { c.fillStyle = fill; c.fill(); } c.strokeStyle = stroke; c.lineWidth = 2; c.stroke(); c.restore();
  };

  // ---------- 확률과 통계용 도구 ----------
  const fact = (n) => { let r = 1; for (let i = 2; i <= n; i++) r *= i; return r; };
  const nCr = (n, r) => { if (r < 0 || r > n) return 0; r = Math.min(r, n - r); let v = 1; for (let i = 1; i <= r; i++) v = (v * (n - r + i)) / i; return Math.round(v); };
  const nPr = (n, r) => { if (r > n) return 0; let v = 1; for (let i = 0; i < r; i++) v *= n - i; return v; };
  const big = (v) => Number(v).toLocaleString("ko-KR");
  // 오차함수 근사 (Abramowitz–Stegun 7.1.26, 오차 1.5×10⁻⁷) → 표준정규분포의 누적확률
  const erf = (x) => {
    const s = Math.sign(x); x = Math.abs(x);
    const t = 1 / (1 + 0.3275911 * x);
    return s * (1 - ((((1.061405429 * t - 1.453152027) * t + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * Math.exp(-x * x));
  };
  const Phi = (z) => 0.5 * (1 + erf(z / Math.SQRT2));
  const npdf = (x, m, s) => Math.exp(-((x - m) ** 2) / (2 * s * s)) / (s * Math.sqrt(2 * Math.PI));
  const randn = () => { let u = 0, v = 0; while (!u) u = Math.random(); while (!v) v = Math.random(); return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v); };
  const shuffle = (a) => { for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
  // 버튼 줄
  const btns = (el, list) => {
    const d = document.createElement("div"); d.className = "q-actions"; d.style.margin = "8px 0";
    list.forEach(([l, f]) => { const b = document.createElement("button"); b.type = "button"; b.className = "btn small ghost"; b.innerHTML = fmt(l); b.addEventListener("click", f); d.appendChild(b); });
    el.appendChild(d); return d;
  };
  const htmlBox = (el) => { const d = document.createElement("div"); d.className = "wg-html"; el.appendChild(d); return d; };
  // 막대그래프 · 곡선용 캔버스 (격자 없이 아래 축만)
  function chart(el, ratio = 0.6) {
    const cv = document.createElement("canvas"); cv.className = "plot"; el.appendChild(cv);
    const G = { cv };
    G.begin = (xmin, xmax, ymin, ymax, pad = {}) => {
      const w = Math.min(innerW(cv.parentElement) || 320, 640), h = Math.round(w * ratio), dpr = window.devicePixelRatio || 1;
      cv.width = w * dpr; cv.height = h * dpr; cv.style.width = `${w}px`; cv.style.height = `${h}px`;
      const c = cv.getContext("2d"); c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, w, h);
      const L = pad.l ?? 10, R = pad.r ?? 10, T = pad.t ?? 14, B = pad.b ?? 22;
      Object.assign(G, { c, w, h, xmin, xmax, ymin, ymax });
      G.X = (x) => L + ((x - xmin) / (xmax - xmin)) * (w - L - R);
      G.Y = (y) => h - B - ((y - ymin) / (ymax - ymin)) * (h - T - B);
      if (pad.axis !== false) { c.strokeStyle = cssVar("--muted"); c.lineWidth = 1.2; c.beginPath(); c.moveTo(0, G.Y(ymin)); c.lineTo(w, G.Y(ymin)); c.stroke(); }
      return G;
    };
    G.xtick = (x, label) => {
      const c = G.c; c.fillStyle = cssVar("--muted"); c.font = "11px Pretendard, sans-serif";
      const t = String(label ?? x); c.fillText(t, G.X(x) - c.measureText(t).width / 2, G.h - 6);
    };
    G.bar = (x, y, width, color, alpha = 1) => {
      const c = G.c; c.save(); c.globalAlpha = alpha; c.fillStyle = color;
      const x0 = G.X(x - width / 2), x1 = G.X(x + width / 2);
      c.fillRect(x0, G.Y(y), Math.max(1, x1 - x0 - 1), G.Y(G.ymin) - G.Y(y)); c.restore();
    };
    G.curve = (f, color, width = 2.5, from = G.xmin, to = G.xmax, dash = []) => {
      const c = G.c; c.save(); c.setLineDash(dash); c.strokeStyle = color; c.lineWidth = width; c.beginPath();
      for (let i = 0; i <= 300; i++) { const x = from + ((to - from) * i) / 300; const y = G.Y(f(x)); i ? c.lineTo(G.X(x), y) : c.moveTo(G.X(x), y); }
      c.stroke(); c.restore();
    };
    G.area = (f, from, to, fill) => {
      const c = G.c; c.save(); c.fillStyle = fill; c.beginPath(); c.moveTo(G.X(from), G.Y(G.ymin));
      for (let i = 0; i <= 200; i++) { const x = from + ((to - from) * i) / 200; c.lineTo(G.X(x), G.Y(f(x))); }
      c.lineTo(G.X(to), G.Y(G.ymin)); c.closePath(); c.fill(); c.restore();
    };
    G.vline = (x, color, dash = [5, 4], label) => {
      const c = G.c; c.save(); c.setLineDash(dash); c.strokeStyle = color; c.lineWidth = 1.6;
      c.beginPath(); c.moveTo(G.X(x), 8); c.lineTo(G.X(x), G.Y(G.ymin)); c.stroke(); c.restore();
      if (label) { c.fillStyle = color; c.font = "600 12px Pretendard, sans-serif"; c.fillText(label, G.X(x) + 4, 18); }
    };
    G.hline = (y, color, dash = [5, 4], label) => {
      const c = G.c; c.save(); c.setLineDash(dash); c.strokeStyle = color; c.lineWidth = 1.5;
      c.beginPath(); c.moveTo(0, G.Y(y)); c.lineTo(G.w, G.Y(y)); c.stroke(); c.restore();
      if (label) { c.fillStyle = color; c.font = "600 12px Pretendard, sans-serif"; c.fillText(label, G.w - c.measureText(label).width - 6, G.Y(y) - 5); }
    };
    G.seg = (x1, y1, x2, y2, color, width = 2) => { const c = G.c; c.strokeStyle = color; c.lineWidth = width; c.beginPath(); c.moveTo(G.X(x1), G.Y(y1)); c.lineTo(G.X(x2), G.Y(y2)); c.stroke(); };
    return G;
  }
  // 칸(슬롯) 그림: 자리마다 고를 수 있는 가짓수
  const slotsHtml = (list) => `<div class="slots">${list.map(([top, v, bad]) => `<div class="slot${bad ? " bad" : ""}"><div class="small muted">${fmt(top)}</div><b>${fmt(String(v))}</b></div>`).join("")}</div>`;

  const WIDGETS = {
    // 순열 vs 중복순열: 자리마다 몇 가지를 고를 수 있나
    "rep-perm"(el, cfg) {
      wgHead(el, cfg.title || "순열과 중복순열", "n 개에서 r 개를 골라 한 줄로 세웁니다. '같은 것을 또 써도 되나'만 바꿔 보세요. 칸마다 고를 수 있는 가짓수가 달라집니다.");
      const sn = slider(el, { label: "n (재료)", min: 1, max: 6, step: 1, value: cfg.n ?? 4 });
      const sr = slider(el, { label: "r (자리)", min: 1, max: 6, step: 1, value: cfg.r ?? 3 });
      const mode = seg(el, [["perm", "순열 (다시 못 씀)"], ["rep", "중복순열 (또 써도 됨)"]], cfg.mode || "rep");
      const out = htmlBox(el);
      const box = readout(el);
      let sample = "";
      btns(el, [["하나 뽑아 보기", () => { pick(); draw(); }]]);
      const ABC = "ABCDEF";
      const pick = () => {
        const n = sn.get(), r = sr.get();
        if (mode.get() === "rep") sample = Array.from({ length: r }, () => ABC[Math.floor(Math.random() * n)]).join("");
        else sample = r > n ? "" : shuffle(ABC.slice(0, n).split("")).slice(0, r).join("");
      };
      const draw = () => {
        const n = sn.get(), r = sr.get(), rep = mode.get() === "rep";
        const list = Array.from({ length: r }, (_, i) => [`${i + 1}번째`, rep ? n : Math.max(n - i, 0), !rep && n - i <= 0]);
        out.innerHTML = slotsHtml(list) + `<div class="small muted">재료: ${ABC.slice(0, n).split("").join(", ")}${sample ? ` · 뽑힌 예: <b>${sample}</b>` : ""}</div>`;
        const val = rep ? n ** r : nPr(n, r);
        box.innerHTML = rep
          ? `<div class="ro-eq">${tex(`{}_{${n}}\\Pi_{${r}}=${Array(r).fill(n).join("\\times")}=${n}^{${r}}=${big(val)}`, true)}</div>
             <div class="small muted">${fmt(`한 번 쓴 것을 또 쓸 수 있으니 **모든 칸이 ${n}가지**. 그래서 $r$ 이 $n$ 보다 커도 됩니다(비밀번호 네 자리에 같은 숫자가 또 나와도 되듯이).`)}</div>`
          : `<div class="ro-eq">${tex(r > n ? `{}_{${n}}\\mathrm{P}_{${r}}=0` : `{}_{${n}}\\mathrm{P}_{${r}}=${list.map((x) => x[1]).join("\\times")}=${big(val)}`, true)}</div>
             <div class="small muted">${fmt(r > n ? `재료가 ${n}개뿐인데 ${r}자리를 서로 다르게 채울 수는 없습니다.` : `쓴 것은 빠지니 칸마다 **하나씩 줄어듭니다**. 같은 $n$, $r$ 이면 중복순열 쪽이 늘 많거나 같습니다.`)}</div>`;
      };
      redraw.add(draw); [sn, sr].forEach((s) => s.on(() => { sample = ""; draw(); })); mode.on(() => { sample = ""; draw(); }); draw();
    },
    // 같은 것이 있는 순열: 이름표를 떼면 몇 개씩 겹치나
    "same-perm"(el, cfg) {
      wgHead(el, cfg.title || "같은 것이 있는 순열", "글자를 고르면 서로 다른 배열이 모두 나열됩니다. 같은 글자끼리 자리를 바꿔도 똑같아 보이는 만큼 나눕니다.");
      const WORDS = cfg.words || ["AAB", "AABB", "AAAB", "AABC", "AAABB"];
      const w = seg(el, WORDS.map((x) => [x, x]), cfg.word || WORDS[1]);
      const out = htmlBox(el);
      const box = readout(el);
      const perms = (s) => { if (s.length <= 1) return [s]; const set = new Set(); for (let i = 0; i < s.length; i++) for (const p of perms(s.slice(0, i) + s.slice(i + 1))) set.add(s[i] + p); return [...set]; };
      const draw = () => {
        const s = w.get(), n = s.length, cnt = {};
        [...s].forEach((ch) => { cnt[ch] = (cnt[ch] || 0) + 1; });
        const reps = Object.entries(cnt).filter(([, k]) => k > 1);
        const all = perms(s).sort();
        out.innerHTML = `<div class="chips">${all.map((x) => `<span class="chip">${x}</span>`).join("")}</div>`;
        const den = reps.map(([, k]) => `${k}!`).join("\\,");
        const dv = reps.reduce((a, [, k]) => a * fact(k), 1);
        box.innerHTML = `<div class="ro-eq">${tex(`\\frac{${n}!}{${den || "1"}}=\\frac{${fact(n)}}{${dv}}=${all.length}`, true)}</div>
          <div class="small muted">${fmt(`글자마다 이름표를 붙이면(${reps.map(([ch, k]) => Array.from({ length: k }, (_, i) => `${ch}$_${i + 1}$`).join(", ")).join(" / ") || "모두 다름"}) 모두 다른 것이라 $${n}!=${fact(n)}$가지. 이름표를 떼면 ${reps.map(([ch, k]) => `${ch}끼리 자리를 바꾼 $${k}!$가지`).join(", ") || "겹치는 것이 없고"}${reps.length ? "가 똑같아 보이므로 그만큼 나눕니다." : "."}`)}</div>`;
      };
      redraw.add(draw); w.on(draw); draw();
    },
    // 최단 경로 = →와 ↑를 한 줄로 세우기
    "grid-path"(el, cfg) {
      wgHead(el, cfg.title || "격자 위의 최단 경로", "왼쪽 아래 A 에서 오른쪽 위 B 로 가장 짧게 가는 길. 어떤 길이든 →와 ↑의 개수는 같고 순서만 다릅니다.");
      const sm = slider(el, { label: "가로 칸 (→)", min: 1, max: 6, step: 1, value: cfg.m ?? 4 });
      const sn = slider(el, { label: "세로 칸 (↑)", min: 1, max: 5, step: 1, value: cfg.n ?? 3 });
      const cv = document.createElement("canvas"); cv.className = "plot"; el.appendChild(cv);
      const box = readout(el);
      let path = [];
      const newPath = () => { path = shuffle([...Array(sm.get()).fill("→"), ...Array(sn.get()).fill("↑")]); };
      btns(el, [["다른 길 보기", () => { newPath(); draw(); }]]);
      const draw = () => {
        const m = sm.get(), n = sn.get();
        if (path.length !== m + n || path.filter((x) => x === "→").length !== m) newPath();
        const W = Math.min(innerW(cv.parentElement) || 320, 520), cell = Math.min((W - 40) / m, 46), H = Math.round(cell * n + 40), dpr = window.devicePixelRatio || 1;
        cv.width = W * dpr; cv.height = H * dpr; cv.style.width = `${W}px`; cv.style.height = `${H}px`;
        const c = cv.getContext("2d"); c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, W, H);
        const ox = 20, oy = H - 20, X = (i) => ox + i * cell, Y = (j) => oy - j * cell;
        c.strokeStyle = cssVar("--line"); c.lineWidth = 2;
        for (let i = 0; i <= m; i++) { c.beginPath(); c.moveTo(X(i), Y(0)); c.lineTo(X(i), Y(n)); c.stroke(); }
        for (let j = 0; j <= n; j++) { c.beginPath(); c.moveTo(X(0), Y(j)); c.lineTo(X(m), Y(j)); c.stroke(); }
        c.strokeStyle = cssVar("--accent"); c.lineWidth = 4; c.beginPath(); c.moveTo(X(0), Y(0));
        let i = 0, j = 0; path.forEach((s) => { if (s === "→") i++; else j++; c.lineTo(X(i), Y(j)); }); c.stroke();
        c.fillStyle = cssVar("--text"); c.font = "700 13px Pretendard, sans-serif";
        c.fillText("A", X(0) - 14, Y(0) + 14); c.fillText("B", X(m) + 4, Y(n) - 4);
        box.innerHTML = `<div style="font-size:20px;letter-spacing:2px">${path.join("")}</div>
          <div class="ro-eq">${tex(`\\frac{(${m}+${n})!}{${m}!\\,${n}!}={}_{${m + n}}\\mathrm{C}_{${m}}=${big(nCr(m + n, m))}`, true)}</div>
          <div class="small muted">${fmt(`길 하나 = → ${m}개와 ↑ ${n}개를 한 줄로 세운 것. 같은 것이 있는 순열이고, ${m + n}칸 중 →가 들어갈 ${m}칸을 고르는 조합과도 같습니다.`)}</div>`;
      };
      redraw.add(draw); sm.on(draw); sn.on(draw); draw();
    },
    // 중복조합: 공(●) r 개와 칸막이(|) n−1 개
    "stars-bars"(el, cfg) {
      wgHead(el, cfg.title || "중복조합: 공과 칸막이", "n 종류에서 중복을 허락해 r 개를 고르는 방법. 공 r 개 사이에 칸막이 n−1 개를 놓는 방법과 하나씩 대응합니다.");
      const sn = slider(el, { label: "n (종류)", min: 2, max: 5, step: 1, value: cfg.n ?? 3 });
      const sr = slider(el, { label: "r (개수)", min: 1, max: 9, step: 1, value: cfg.r ?? 5 });
      const mode = seg(el, [["0", "0개도 됨"], ["1", "종류마다 1개 이상"]], cfg.atLeast ? "1" : "0");
      const box = readout(el);
      let xs = [];
      const roll = () => {
        const n = sn.get(), r = sr.get(), min = Number(mode.get());
        if (r < n * min) { xs = []; return; }
        xs = Array(n).fill(min); for (let k = 0; k < r - n * min; k++) xs[Math.floor(Math.random() * n)]++;
      };
      btns(el, [["다르게 나눠 보기", () => { roll(); draw(); }]]);
      const NAMES = cfg.names || ["사과", "배", "귤", "감", "키위"];
      const draw = () => {
        const n = sn.get(), r = sr.get(), min = Number(mode.get());
        if (xs.length !== n || xs.reduce((a, b) => a + b, 0) !== r || xs.some((v) => v < min)) roll();
        if (!xs.length) { box.innerHTML = fmt(`종류마다 1개 이상이면 $r\\ge n$ 이어야 합니다. 지금은 $r=${r}<n=${n}$ 이라 0가지.`); return; }
        const line = xs.map((v) => "●".repeat(v)).join(` <span style="color:var(--bad)">|</span> `);
        const rest = r - n * min, val = nCr(n + rest - 1, rest);
        box.innerHTML = `<div style="font-size:22px;letter-spacing:1px">${line}</div>
          <div class="small">${xs.map((v, k) => `${NAMES[k]} ${v}`).join(" · ")}</div>
          <div class="ro-eq">${min ? tex(`{}_{${n}}\\mathrm{H}_{${rest}}={}_{${n + rest - 1}}\\mathrm{C}_{${rest}}=${big(val)}`, true)
            : tex(`{}_{${n}}\\mathrm{H}_{${r}}={}_{${n}+${r}-1}\\mathrm{C}_{${r}}={}_{${n + r - 1}}\\mathrm{C}_{${r}}=${big(val)}`, true)}</div>
          <div class="small muted">${fmt(min ? `종류마다 하나씩 먼저 나눠 주고, 남은 ${rest}개를 자유롭게 나눕니다.` : `● ${r}개와 | ${n - 1}개, 모두 ${n + r - 1}자리 중 ●가 들어갈 ${r}자리를 고르면 나눔 하나가 정해집니다. 같은 종류끼리는 순서가 없으니 '조합'입니다.`)}</div>`;
      };
      redraw.add(draw); [sn, sr].forEach((s) => s.on(draw)); mode.on(draw); draw();
    },
    // 파스칼의 삼각형과 이항계수
    "pascal"(el, cfg) {
      wgHead(el, cfg.title || "파스칼의 삼각형과 (a+b)ⁿ", "n 줄의 수가 $(a+b)^n$ 의 계수입니다. k 를 움직이면 그 수가 바로 위 두 수의 합임이 보입니다.");
      const sn = slider(el, { label: "n", min: 1, max: 10, step: 1, value: cfg.n ?? 4 });
      const sk = slider(el, { label: "k", min: 0, max: 10, step: 1, value: cfg.k ?? 2 });
      const out = htmlBox(el);
      const box = readout(el);
      const draw = () => {
        const n = sn.get(), k = Math.min(sk.get(), n);
        let h = `<div class="pascal">`;
        for (let i = 0; i <= n; i++) {
          h += `<div class="prow">${Array.from({ length: i + 1 }, (_, j) => {
            const cls = i === n && j === k ? "hit" : i === n - 1 && (j === k || j === k - 1) ? "par" : i === n ? "row" : "";
            return `<span class="pc ${cls}">${nCr(i, j)}</span>`;
          }).join("")}</div>`;
        }
        out.innerHTML = h + `</div>`;
        const terms = Array.from({ length: n + 1 }, (_, j) => {
          const co = nCr(n, j), a = n - j, b = j;
          return `${co === 1 ? "" : co}${a ? (a === 1 ? "a" : `a^{${a}}`) : ""}${b ? (b === 1 ? "b" : `b^{${b}}`) : ""}`;
        });
        box.innerHTML = `<div style="line-height:2">${tex(`(a+b)^{${n}}=`)} ${terms.map((t) => tex(t)).join(" + ")}</div>
          <div class="ro-eq">${tex(k === 0 || k === n ? `{}_{${n}}\\mathrm{C}_{${k}}=1` : `{}_{${n}}\\mathrm{C}_{${k}}={}_{${n - 1}}\\mathrm{C}_{${k - 1}}+{}_{${n - 1}}\\mathrm{C}_{${k}}=${nCr(n - 1, k - 1)}+${nCr(n - 1, k)}=${nCr(n, k)}`, true)}</div>
          <div class="small muted">${fmt(`$a^{${n - k}}b^{${k}}$ 의 계수 = ${n}개의 괄호 중 $b$ 를 꺼낼 ${k}개를 고르는 방법 $={}_{${n}}\\mathrm{C}_{${k}}$. 한 줄의 합은 $2^{${n}}=${2 ** n}$.`)}</div>`;
      };
      redraw.add(draw); sn.on(draw); sk.on(draw); draw();
    },
    // 통계적 확률: 많이 던질수록 상대도수가 한 값에 가까워진다
    "freq-sim"(el, cfg) {
      wgHead(el, cfg.title || "많이 던지면 상대도수는 어디로 갈까", "버튼을 눌러 던지는 횟수를 늘려 보세요. 가로축은 던진 횟수(1, 10, 100, …), 세로축은 그때까지의 상대도수입니다.");
      const EV = {
        coin: { label: "동전 앞면", p: 0.5, t: "\\frac12" },
        die: { label: "주사위 1의 눈", p: 1 / 6, t: "\\frac16" },
        sum7: { label: "주사위 두 개 합 7", p: 6 / 36, t: "\\frac{6}{36}" },
        tack: { label: "압정 바늘 위", p: 0.62, t: null },
      };
      const ev = seg(el, Object.entries(EV).map(([k, v]) => [k, v.label]), cfg.event || "coin");
      const G = chart(el, 0.62);
      const box = readout(el);
      let n = 0, hit = 0, hist = [];
      const reset = () => { n = 0; hit = 0; hist = []; };
      const run = (k) => { const p = EV[ev.get()].p; for (let i = 0; i < k && n < 10000; i++) { n++; if (Math.random() < p) hit++; hist.push(hit / n); } draw(); };
      btns(el, [["+10번", () => run(10)], ["+100번", () => run(100)], ["+1000번", () => run(1000)], ["처음부터", () => { reset(); draw(); }]]);
      const draw = () => {
        const e = EV[ev.get()];
        G.begin(0, 4, 0, 1, { l: 30 });
        [0, 0.25, 0.5, 0.75, 1].forEach((y) => { G.hline(y, cssVar("--line"), []); G.c.fillStyle = cssVar("--muted"); G.c.font = "11px Pretendard, sans-serif"; G.c.fillText(String(y), 2, G.Y(y) + 4); });
        [[0, "1"], [1, "10"], [2, "100"], [3, "1000"], [4, "10000"]].forEach(([x, l]) => G.xtick(x, l));
        if (e.t) G.hline(e.p, cssVar("--good"), [6, 4], "수학적 확률");
        if (hist.length) {
          const c = G.c; c.strokeStyle = cssVar("--accent"); c.lineWidth = 2; c.beginPath();
          hist.forEach((f, i) => { const x = G.X(Math.log10(i + 1)), y = G.Y(f); i ? c.lineTo(x, y) : c.moveTo(x, y); }); c.stroke();
        }
        box.innerHTML = n
          ? `<div>${fmt(`${n}번 중 ${hit}번 → 상대도수 $\\frac{${hit}}{${n}}\\approx${num(hit / n, 3)}$`)}</div>
             <div class="small muted">${fmt(e.t ? `수학적 확률 $${e.t}\\approx${num(e.p, 3)}$. 처음에는 크게 흔들리지만 횟수가 늘수록 이 값 근처에 머뭅니다. 이 '머무는 값'이 통계적 확률입니다.` : `압정은 모양이 비대칭이라 '같은 정도로 기대'할 수 없어 수학적 확률을 계산할 수 없습니다. 많이 던져서 상대도수가 머무는 값으로 확률을 정합니다.`)}</div>`
          : `<div class="small muted">아직 던지지 않았습니다.</div>`;
      };
      redraw.add(draw); ev.on(() => { reset(); draw(); }); draw();
    },
    // 벤 다이어그램: 사건의 연산과 확률의 덧셈정리
    "venn"(el, cfg) {
      wgHead(el, cfg.title || "사건의 연산과 확률", "연산을 고르면 해당하는 영역이 칠해지고 근원사건이 나열됩니다. 모든 근원사건이 같은 정도로 일어날 때 확률 = 개수 ÷ 전체 개수.");
      const U = cfg.U || 12;
      const A = new Set(cfg.A || [2, 4, 6, 8, 10, 12]), B = new Set(cfg.B || [3, 6, 9, 12]);
      const OPS = [["u", "$A\\cup B$"], ["i", "$A\\cap B$"], ["a-b", "$A\\cap B^C$"], ["ac", "$A^C$"], ["uc", "$(A\\cup B)^C$"]];
      const op = seg(el, OPS, cfg.op || "u");
      const cv = document.createElement("canvas"); cv.className = "plot"; el.appendChild(cv);
      const box = readout(el);
      const inR = { u: (a, b) => a || b, i: (a, b) => a && b, "a-b": (a, b) => a && !b, ac: (a) => !a, uc: (a, b) => !a && !b };
      const draw = () => {
        const w = Math.min(innerW(cv.parentElement) || 320, 560), h = Math.round(w * 0.62), dpr = window.devicePixelRatio || 1;
        cv.width = w * dpr; cv.height = h * dpr; cv.style.width = `${w}px`; cv.style.height = `${h}px`;
        const c = cv.getContext("2d"); c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, w, h);
        const r = h * 0.36, ca = [w * 0.39, h * 0.52], cb = [w * 0.61, h * 0.52];
        const f = inR[op.get()];
        c.fillStyle = cssVar("--accent-soft");
        const step = 3;
        for (let x = 6; x < w - 6; x += step) for (let y = 6; y < h - 6; y += step) {
          const ia = (x - ca[0]) ** 2 + (y - ca[1]) ** 2 < r * r, ib = (x - cb[0]) ** 2 + (y - cb[1]) ** 2 < r * r;
          if (f(ia, ib)) c.fillRect(x, y, step, step);
        }
        c.strokeStyle = cssVar("--muted"); c.lineWidth = 1.5; c.strokeRect(4, 4, w - 8, h - 8);
        c.strokeStyle = cssVar("--accent"); c.lineWidth = 2.5; c.beginPath(); c.arc(ca[0], ca[1], r, 0, Math.PI * 2); c.stroke();
        c.strokeStyle = cssVar("--good"); c.beginPath(); c.arc(cb[0], cb[1], r, 0, Math.PI * 2); c.stroke();
        c.font = "700 14px Pretendard, sans-serif"; c.fillStyle = cssVar("--accent"); c.fillText("A", ca[0] - r * 0.9, ca[1] - r * 0.85);
        c.fillStyle = cssVar("--good"); c.fillText("B", cb[0] + r * 0.75, cb[1] - r * 0.85);
        c.fillStyle = cssVar("--muted"); c.fillText("S", 12, 22);
        const groups = { ab: [], a: [], b: [], n: [] };
        for (let k = 1; k <= U; k++) groups[A.has(k) && B.has(k) ? "ab" : A.has(k) ? "a" : B.has(k) ? "b" : "n"].push(k);
        const spots = {
          a: groups.a.map((_, i) => [ca[0] - r * 0.6 + (i % 2) * r * 0.32, ca[1] - r * 0.45 + Math.floor(i / 2) * r * 0.36]),
          ab: groups.ab.map((_, i) => [w / 2 - 6, ca[1] - r * 0.4 + i * r * 0.36]),
          b: groups.b.map((_, i) => [cb[0] + r * 0.25 + (i % 2) * r * 0.32, cb[1] - r * 0.45 + Math.floor(i / 2) * r * 0.36]),
          n: groups.n.map((_, i) => [[16, w - 30, 16, w - 30, w / 2 - 6, 40, w - 54, 16, w - 30][i % 9], [h - 14, h - 14, h * 0.45, h * 0.45, h - 10, h - 34, 24, h * 0.3, h * 0.3][i % 9]]),
        };
        c.font = "600 13px Pretendard, sans-serif"; c.fillStyle = cssVar("--text");
        Object.keys(groups).forEach((g) => groups[g].forEach((k, i) => c.fillText(String(k), spots[g][i][0], spots[g][i][1] + 4)));
        const res = []; for (let k = 1; k <= U; k++) if (f(A.has(k), B.has(k))) res.push(k);
        const lbl = OPS.find((o) => o[0] === op.get())[1];
        const nab = groups.ab.length;
        box.innerHTML = `<div>${fmt(`${lbl} $=\\{${res.join(", ")}\\}$ → 확률 $\\frac{${res.length}}{${U}}$`)}</div>
          <div class="small muted" style="margin-top:4px">${fmt(`표본공간 $S=\\{1, 2, \\cdots, ${U}\\}$ 에서 하나를 뽑는다. $A$: ${cfg.aName || "2의 배수"}, $B$: ${cfg.bName || "3의 배수"}. 덧셈정리 $P(A\\cup B)=P(A)+P(B)-P(A\\cap B)=\\frac{${A.size}}{${U}}+\\frac{${B.size}}{${U}}-\\frac{${nab}}{${U}}=\\frac{${A.size + B.size - nab}}{${U}}$. ${nab ? "" : "$A\\cap B=\\varnothing$: 배반사건이라 그냥 더합니다."}`)}</div>`;
      };
      redraw.add(draw); op.on(draw); draw();
    },
    // 조건부확률: 넓이 1 인 정사각형을 나눠 보기
    "cond-area"(el, cfg) {
      const an = cfg.aName || "A", bn = cfg.bName || "B";
      wgHead(el, cfg.title || "넓이로 보는 조건부확률", `정사각형 전체가 확률 1 입니다. 왼쪽 기둥이 사건 ${an}, 칠한 부분이 사건 ${bn}. 조건부확률은 '어느 기둥 안에서' 비율을 재는 것입니다.`);
      const sa = slider(el, { label: `P(${an})`, min: 0.01, max: 0.99, step: 0.01, value: cfg.pa ?? 0.4, show: (v) => num(v, 2) });
      const s1 = slider(el, { label: `P(${bn}|${an})`, min: 0, max: 1, step: 0.01, value: cfg.pba ?? 0.7, show: (v) => num(v, 2) });
      const s2 = slider(el, { label: `P(${bn}|${an}ᶜ)`, min: 0, max: 1, step: 0.01, value: cfg.pbac ?? 0.2, show: (v) => num(v, 2) });
      const G = chart(el, 0.7);
      const box = readout(el);
      const draw = () => {
        const pa = sa.get(), p1 = s1.get(), p2 = s2.get();
        G.begin(0, 1, 0, 1, { l: 6, r: 6, b: 22, t: 8, axis: false });
        const c = G.c;
        c.fillStyle = cssVar("--accent-soft"); c.fillRect(G.X(0), G.Y(1), G.X(pa) - G.X(0), G.Y(0) - G.Y(1));
        c.fillStyle = cssVar("--good-soft"); c.fillRect(G.X(pa), G.Y(1), G.X(1) - G.X(pa), G.Y(0) - G.Y(1));
        c.save(); c.globalAlpha = 0.85;
        c.fillStyle = cssVar("--accent"); c.fillRect(G.X(0), G.Y(p1), G.X(pa) - G.X(0), G.Y(0) - G.Y(p1));
        c.fillStyle = cssVar("--good"); c.fillRect(G.X(pa), G.Y(p2), G.X(1) - G.X(pa), G.Y(0) - G.Y(p2));
        c.restore();
        c.strokeStyle = cssVar("--text"); c.lineWidth = 1.5; c.strokeRect(G.X(0), G.Y(1), G.X(1) - G.X(0), G.Y(0) - G.Y(1));
        c.beginPath(); c.moveTo(G.X(pa), G.Y(0)); c.lineTo(G.X(pa), G.Y(1)); c.stroke();
        G.c.fillStyle = cssVar("--text"); G.c.font = "600 12px Pretendard, sans-serif";
        G.c.fillText(an, (G.X(0) + G.X(pa)) / 2 - 8, G.h - 6); G.c.fillText(`${an}ᶜ`, (G.X(pa) + G.X(1)) / 2 - 8, G.h - 6);
        const ab = pa * p1, acb = (1 - pa) * p2, pb = ab + acb;
        const indep = Math.abs(p1 - p2) < 0.005;
        box.innerHTML = `<div class="ro-eq">${tex(`P(${an}\\cap ${bn})=P(${an})P(${bn}|${an})`, true)}</div><div class="ro-eq">${tex(`=${num(pa, 2)}\\times${num(p1, 2)}=${num(ab, 4)}`, true)}</div>
          <div class="ro-eq">${tex(`P(${bn})=${num(ab, 4)}+${num(acb, 4)}=${num(pb, 4)}`, true)}</div>
          <div class="ro-eq">${tex(pb > 0 ? `P(${an}|${bn})=\\frac{P(${an}\\cap ${bn})}{P(${bn})}` : `P(${bn})=0`, true)}</div>${pb > 0 ? `<div class="ro-eq">${tex(`=\\frac{${num(ab, 4)}}{${num(pb, 4)}}\\approx${num(ab / pb, 3)}`, true)}</div>` : ""}
          <div class="small muted">${fmt(`진한 파랑 = $${an}\\cap ${bn}$, 진한 초록 = $${an}^C\\cap ${bn}$. $P(${bn}|${an})$ 는 왼쪽 기둥 안에서 칠한 비율, $P(${an}|${bn})$ 는 **칠한 부분 전체 중** 파랑의 비율이라 서로 다릅니다. ${indep ? `지금은 두 기둥의 칠한 높이가 같습니다: ${an}이 일어나든 아니든 ${bn}의 확률이 같으니 **독립**($P(${an}\\cap ${bn})=P(${an})P(${bn})$).` : `두 기둥의 칠한 높이가 다르면 ${an}이 ${bn}에 영향을 줍니다(종속). 높이를 같게 맞춰 보세요.`}`)}</div>`;
      };
      redraw.add(draw); [sa, s1, s2].forEach((s) => s.on(draw)); draw();
    },
    // 이산확률분포: 막대그래프 · 평균(무게중심) · 표준편차
    "dist-bar"(el, cfg) {
      wgHead(el, cfg.title || "확률분포와 평균 · 분산", "분포를 고르세요. 평균은 막대들의 '무게중심', 표준편차는 평균에서 흩어진 정도입니다. a, b 를 바꾸면 $Y=aX+b$ 의 평균·분산이 어떻게 변하는지 보입니다.");
      const PRE = {
        die: { label: "주사위 눈", xs: [1, 2, 3, 4, 5, 6], ws: [1, 1, 1, 1, 1, 1] },
        coin3: { label: "동전 3개 앞면 수", xs: [0, 1, 2, 3], ws: [1, 3, 3, 1] },
        sum2: { label: "주사위 2개 합", xs: [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], ws: [1, 2, 3, 4, 5, 6, 5, 4, 3, 2, 1] },
        skew: { label: "치우친 분포", xs: [0, 1, 2, 3, 4], ws: [8, 6, 3, 2, 1] },
      };
      const pre = seg(el, Object.entries(PRE).map(([k, v]) => [k, v.label]), cfg.preset || "die");
      const sa = slider(el, { label: "a", min: -2, max: 3, step: 1, value: 1 });
      const sb = slider(el, { label: "b", min: -3, max: 5, step: 1, value: 0 });
      const G = chart(el, 0.55);
      const box = readout(el);
      const draw = () => {
        const d = PRE[pre.get()], W = d.ws.reduce((x, y) => x + y, 0), ps = d.ws.map((w) => w / W);
        const E = d.xs.reduce((s, x, i) => s + x * ps[i], 0), E2 = d.xs.reduce((s, x, i) => s + x * x * ps[i], 0), V = E2 - E * E, sd = Math.sqrt(V);
        const lo = d.xs[0] - 1, hi = d.xs[d.xs.length - 1] + 1, pm = Math.max(...ps);
        G.begin(lo, hi, 0, pm * 1.25);
        const c = G.c; c.save(); c.fillStyle = cssVar("--warn-bg"); c.fillRect(G.X(E - sd), 8, G.X(E + sd) - G.X(E - sd), G.Y(0) - 8); c.restore();
        d.xs.forEach((x, i) => { G.bar(x, ps[i], 0.7, cssVar("--accent")); G.xtick(x); });
        G.vline(E, cssVar("--bad"), [], `평균 ${num(E, 2)}`);
        const a = sa.get(), b = sb.get();
        const fr = (w) => `\\frac{${w}}{${W}}`;
        box.innerHTML = `<div class="small">${fmt(`$P(X=x)$: ${d.xs.map((x, i) => `$${x}$→$${fr(d.ws[i])}$`).join(", ")}`)}</div>
          <div class="ro-eq">${tex(`E(X)=\\sum x\\,P(X=x)=${num(E, 4)}`, true)}</div>
          <div class="ro-eq">${tex(`V(X)=E(X^2)-\\{E(X)\\}^2`, true)}</div>
          <div class="ro-eq">${tex(`=${num(E2, 4)}-${num(E, 4)}^2=${num(V, 4)}`, true)}</div>
          <div class="ro-eq">${tex(`\\sigma(X)=\\sqrt{V(X)}=${num(sd, 3)}`, true)}</div>
          <div class="small" style="margin-top:6px">${fmt(`$Y=${a === 1 ? "" : a === -1 ? "-" : a}X${b ? (b > 0 ? `+${b}` : b) : ""}$ 이면`)}</div>
          <div class="ro-eq">${tex(`E(Y)=${a}E(X)${b ? (b > 0 ? `+${b}` : b) : ""}=${num(a * E + b, 3)}`, true)}</div>
          <div class="ro-eq">${tex(`V(Y)=${a < 0 ? `(${a})` : a}^2V(X)=${num(a * a * V, 3)},\\ \\sigma(Y)=${num(Math.abs(a) * sd, 3)}`, true)}</div>
          <div class="small muted">${fmt(`노란 띠가 평균 $\\pm$ 표준편차. $b$ 만큼 옮기면 평균만 옮겨지고 흩어진 정도는 그대로, $a$ 배 하면 흩어진 폭도 $|a|$ 배가 됩니다(분산은 $a^2$ 배).`)}</div>`;
      };
      redraw.add(draw); pre.on(draw); sa.on(draw); sb.on(draw); draw();
    },
    // 이항분포 B(n, p)
    "binom-bars"(el, cfg) {
      wgHead(el, cfg.title || "이항분포 B(n, p)", "성공 확률이 p 인 시행을 n 번 독립적으로 할 때 성공 횟수 X 의 분포. n 이 커지면 모양이 어떻게 되는지 보세요.");
      const sn = slider(el, { label: "n", min: 1, max: 60, step: 1, value: cfg.n ?? 10 });
      const sp = slider(el, { label: "p", min: 0.05, max: 0.95, step: 0.05, value: cfg.p ?? 0.3, show: (v) => num(v, 2) });
      const sk = slider(el, { label: "k (강조)", min: 0, max: 60, step: 1, value: cfg.k ?? 3 });
      const nc = seg(el, [["0", "막대만"], ["1", "정규분포 곡선 겹치기"]], cfg.curve ? "1" : "0");
      const G = chart(el, 0.58);
      const box = readout(el);
      const draw = () => {
        const n = sn.get(), p = sp.get(), k = Math.min(sk.get(), n), q = 1 - p;
        const ps = Array.from({ length: n + 1 }, (_, j) => nCr(n, j) * p ** j * q ** (n - j));
        const m = n * p, sd = Math.sqrt(n * p * q);
        G.begin(-0.8, n + 0.8, 0, Math.max(...ps) * 1.2);
        ps.forEach((v, j) => G.bar(j, v, 0.8, j === k ? cssVar("--bad") : cssVar("--accent"), j === k ? 1 : 0.85));
        const st = n <= 12 ? 1 : n <= 30 ? 5 : 10;
        for (let j = 0; j <= n; j += st) G.xtick(j);
        G.vline(m, cssVar("--good"), [5, 4], `np=${num(m, 2)}`);
        if (nc.get() === "1") G.curve((x) => npdf(x, m, sd), cssVar("--warn"), 2.5);
        box.innerHTML = `<div class="ro-eq">${tex(`P(X=${k})={}_{${n}}\\mathrm{C}_{${k}}(${num(p, 2)})^{${k}}(${num(q, 2)})^{${n - k}}\\approx${num(ps[k], 4)}`, true)}</div>
          <div class="ro-eq">${tex(`E(X)=np=${num(m, 3)},\\quad V(X)=npq=${num(n * p * q, 3)}`, true)}</div><div class="ro-eq">${tex(`\\sigma(X)=\\sqrt{npq}=${num(sd, 3)}`, true)}</div>
          <div class="small muted">${fmt(`$${k}$번 성공하는 '자리'를 고르는 ${"$"}{}_{${n}}\\mathrm{C}_{${k}}$가지 × 그 하나의 확률. ${n >= 30 ? "n 이 충분히 크면 막대 모양이 종 모양(정규분포)에 가까워집니다." : "n 을 30 이상으로 올려 모양을 보세요."}`)}</div>`;
      };
      redraw.add(draw); [sn, sp, sk].forEach((s) => s.on(draw)); nc.on(draw); draw();
    },
    // 정규분포의 모양: 평균은 위치, 표준편차는 폭
    "normal-curve"(el, cfg) {
      wgHead(el, cfg.title || "정규분포 N(m, σ²)의 모양", "m 은 곡선의 위치(대칭축), σ 는 퍼진 정도. 점선은 표준정규분포 N(0, 1). 어떤 경우든 곡선 아래 전체 넓이는 1 입니다.");
      const sm = slider(el, { label: "평균 m", min: -3, max: 3, step: 0.5, value: cfg.m ?? 1, show: (v) => num(v, 1) });
      const ss = slider(el, { label: "표준편차 σ", min: 0.5, max: 2.5, step: 0.25, value: cfg.s ?? 1.5, show: (v) => num(v, 2) });
      const kk = seg(el, [["1", "m±σ"], ["2", "m±2σ"], ["3", "m±3σ"]], "1");
      const G = chart(el, 0.6);
      const box = readout(el);
      const draw = () => {
        const m = sm.get(), s = ss.get(), k = Number(kk.get());
        G.begin(-8, 8, 0, 0.85);
        G.area((x) => npdf(x, m, s), m - k * s, m + k * s, cssVar("--accent-soft"));
        G.curve((x) => npdf(x, 0, 1), cssVar("--muted"), 1.5, -8, 8, [5, 4]);
        G.curve((x) => npdf(x, m, s), cssVar("--accent"), 3);
        G.vline(m, cssVar("--bad"), [5, 4], "m");
        for (let x = -8; x <= 8; x += 2) G.xtick(x);
        const pr = [0, 0.6827, 0.9545, 0.9973][k];
        box.innerHTML = `<div class="ro-eq">${tex(`f(x)=\\frac{1}{\\sqrt{2\\pi}\\,\\sigma}e^{-\\frac{(x-m)^2}{2\\sigma^2}}`, true)}</div><div class="small">${fmt(`꼭대기 높이 $\\frac{1}{\\sqrt{2\\pi}\\,\\sigma}\\approx${num(1 / (s * Math.sqrt(2 * Math.PI)), 3)}$`)}</div>
          <div class="small">${fmt(`$P(m-${k}\\sigma\\le X\\le m+${k}\\sigma)\\approx${pr}$ — m, σ 가 무엇이든 같습니다.`)}</div>
          <div class="small muted">${fmt(`σ 가 커지면 넓게 퍼지면서 **낮아집니다**(전체 넓이가 1 로 고정이므로). 식은 외울 필요 없고, '종 모양 · $x=m$ 대칭 · 넓이 1'을 기억하면 됩니다.`)}</div>`;
      };
      redraw.add(draw); sm.on(draw); ss.on(draw); kk.on(draw); draw();
    },
    // 표준화: X ~ N(m, σ²) → Z = (X − m)/σ
    "normal-area"(el, cfg) {
      const m = cfg.m ?? 60, s = cfg.s ?? 10, unit = cfg.unit || "점", name = cfg.name || "시험 점수";
      wgHead(el, cfg.title || "표준화해서 확률 구하기", `${name} X 가 정규분포 N(${m}, ${s}²) 를 따릅니다. 구간을 움직이면 Z 값과 확률이 함께 바뀝니다.`);
      const sa = slider(el, { label: `a (${unit})`, min: m - 3 * s, max: m + 3 * s, step: s / 10, value: cfg.a ?? m - s / 2, show: (v) => num(v, 1) });
      const sb = slider(el, { label: `b (${unit})`, min: m - 3 * s, max: m + 3 * s, step: s / 10, value: cfg.b ?? m + 2 * s, show: (v) => num(v, 1) });
      const G = chart(el, 0.55);
      const box = readout(el);
      const draw = () => {
        let a = sa.get(), b = sb.get(); if (a > b) [a, b] = [b, a];
        G.begin(m - 4 * s, m + 4 * s, 0, npdf(m, m, s) * 1.15);
        G.area((x) => npdf(x, m, s), a, b, cssVar("--accent-soft"));
        G.curve((x) => npdf(x, m, s), cssVar("--accent"), 3);
        for (let z = -3; z <= 3; z++) G.xtick(m + z * s, `${m + z * s}`);
        G.vline(m, cssVar("--muted"), [3, 3]);
        const za = (a - m) / s, zb = (b - m) / s, pr = Phi(zb) - Phi(za);
        const t = (z) => num(Math.abs(Phi(z) - 0.5), 4);
        box.innerHTML = `<div class="ro-eq">${tex(`P(${num(a, 1)}\\le X\\le ${num(b, 1)})`, true)}</div>
          <div class="ro-eq">${tex(`=P\\left(\\tfrac{${num(a, 1)}-${m}}{${s}}\\le Z\\le \\tfrac{${num(b, 1)}-${m}}{${s}}\\right)`, true)}</div>
          <div class="ro-eq">${tex(`=P(${num(za, 2)}\\le Z\\le ${num(zb, 2)})\\approx ${num(pr, 4)}`, true)}</div>
          <div class="small muted">${fmt(`표준정규분포표 값: $P(0\\le Z\\le ${num(Math.abs(za), 2)})=${t(za)}$, $P(0\\le Z\\le ${num(Math.abs(zb), 2)})=${t(zb)}$. ${za < 0 && zb > 0 ? "0 을 사이에 두면 두 값을 **더하고**," : "같은 쪽이면 두 값을 **빼서**"} 구합니다. Z 값 = '평균에서 표준편차 몇 개만큼 떨어졌나'.`)}</div>`;
      };
      redraw.add(draw); sa.on(draw); sb.on(draw); draw();
    },
    // 표본평균의 분포: 표본이 클수록 좁아진다
    "sample-mean"(el, cfg) {
      wgHead(el, cfg.title || "표본평균은 어떻게 퍼질까", "모집단에서 크기 n 인 표본을 뽑아 평균을 내는 일을 여러 번 합니다. 막대는 표본평균들의 분포, 곡선은 이론값 N(m, σ²/n).");
      const POP = {
        die: { label: "주사위 눈", xs: [1, 2, 3, 4, 5, 6], ws: [1, 1, 1, 1, 1, 1] },
        skew: { label: "치우친 모집단", xs: [0, 1, 2, 3, 4, 5, 6], ws: [10, 6, 4, 2, 1, 1, 1] },
      };
      const pop = seg(el, Object.entries(POP).map(([k, v]) => [k, v.label]), cfg.pop || "die");
      const sn = slider(el, { label: "표본 크기 n", min: 1, max: 30, step: 1, value: cfg.n ?? 4 });
      const G = chart(el, 0.6);
      const box = readout(el);
      let means = [];
      const draw1 = () => {
        const d = POP[pop.get()], W = d.ws.reduce((a, b) => a + b, 0), cum = [];
        d.ws.reduce((a, w, i) => (cum[i] = a + w / W), 0);
        const one = () => { const u = Math.random(); return d.xs[cum.findIndex((c) => u <= c + 1e-12)]; };
        return one;
      };
      const run = (k) => { const one = draw1(), n = sn.get(); for (let t = 0; t < k; t++) { let s = 0; for (let i = 0; i < n; i++) s += one(); means.push(s / n); } draw(); };
      btns(el, [["표본 10번", () => run(10)], ["표본 200번", () => run(200)], ["지우기", () => { means = []; draw(); }]]);
      const draw = () => {
        const d = POP[pop.get()], n = sn.get(), W = d.ws.reduce((a, b) => a + b, 0), ps = d.ws.map((w) => w / W);
        const m = d.xs.reduce((s, x, i) => s + x * ps[i], 0), V = d.xs.reduce((s, x, i) => s + x * x * ps[i], 0) - m * m;
        const lo = d.xs[0] - 0.5, hi = d.xs[d.xs.length - 1] + 0.5, bins = 36, bw = (hi - lo) / bins;
        const cnt = Array(bins).fill(0); means.forEach((v) => { cnt[Math.min(bins - 1, Math.max(0, Math.floor((v - lo) / bw)))]++; });
        const dens = cnt.map((c) => (means.length ? c / (means.length * bw) : 0));
        const peak = npdf(m, m, Math.sqrt(V / n));
        G.begin(lo, hi, 0, Math.max(peak, ...dens) * 1.15);
        dens.forEach((v, i) => v && G.bar(lo + (i + 0.5) * bw, v, bw, cssVar("--accent"), 0.8));
        G.curve((x) => npdf(x, m, Math.sqrt(V / n)), cssVar("--warn"), 2.5);
        d.xs.forEach((x) => G.xtick(x));
        G.vline(m, cssVar("--bad"), [5, 4], "m");
        const k = means.length, mm = k ? means.reduce((a, b) => a + b, 0) / k : 0, ss = k > 1 ? Math.sqrt(means.reduce((a, b) => a + (b - mm) ** 2, 0) / (k - 1)) : 0;
        box.innerHTML = `<div class="small">${fmt(`모집단: $m=${num(m, 3)}$, $\\sigma=${num(Math.sqrt(V), 3)}$`)}</div><div class="ro-eq">${tex(`E(\\overline{X})=${num(m, 3)},\\quad \\sigma(\\overline{X})=\\frac{\\sigma}{\\sqrt{${n}}}=${num(Math.sqrt(V / n), 3)}`, true)}</div>
          <div class="small">${fmt(k ? `뽑은 표본 ${k}개: 표본평균들의 평균 ${num(mm, 3)}, 표준편차 ${num(ss, 3)}` : "버튼을 눌러 표본을 뽑아 보세요.")}</div>
          <div class="small muted">${fmt(`n 이 커지면 표본평균은 m 근처로 모이고 폭은 $\\frac{1}{\\sqrt n}$ 배로 줄어듭니다. 모집단이 치우쳐 있어도 n 이 크면 종 모양이 됩니다.`)}</div>`;
      };
      redraw.add(draw); pop.on(() => { means = []; draw(); }); sn.on(() => { means = []; draw(); }); draw();
    },
    // 신뢰구간: 20번 뽑으면 몇 개가 m 을 품을까
    "ci-sim"(el, cfg) {
      const m = cfg.m ?? 50, s = cfg.s ?? 10;
      wgHead(el, cfg.title || "신뢰구간 20개 그려 보기", `모평균 m=${m}, σ=${s} 인 모집단에서 크기 n 인 표본을 20번 뽑아 신뢰구간을 그립니다. 빨간 구간은 m 을 놓친 것.`);
      const sn = slider(el, { label: "표본 크기 n", min: 4, max: 100, step: 1, value: cfg.n ?? 25 });
      const lv = seg(el, [["1.96", "95%"], ["2.58", "99%"]], "1.96");
      const G = chart(el, 0.8);
      const box = readout(el);
      let ivs = [], tot = 0, hit = 0;
      const run = () => {
        const n = sn.get(), z = Number(lv.get()), h = (z * s) / Math.sqrt(n);
        ivs = Array.from({ length: 20 }, () => { let t = 0; for (let i = 0; i < n; i++) t += m + s * randn(); const xb = t / n; return [xb - h, xb + h]; });
        ivs.forEach(([a, b]) => { tot++; if (a <= m && m <= b) hit++; });
        draw();
      };
      btns(el, [["20번 뽑기", run], ["누적 지우기", () => { tot = 0; hit = 0; ivs = []; draw(); }]]);
      const draw = () => {
        const n = sn.get(), z = Number(lv.get()), h = (z * s) / Math.sqrt(n);
        G.begin(m - 15, m + 15, 0, 21, { axis: true });
        G.vline(m, cssVar("--good"), [5, 4], "m");
        ivs.forEach(([a, b], i) => { const ok = a <= m && m <= b; G.seg(Math.max(a, m - 15), i + 1, Math.min(b, m + 15), i + 1, ok ? cssVar("--accent") : cssVar("--bad"), 3); G.c.fillStyle = ok ? cssVar("--accent") : cssVar("--bad"); G.c.beginPath(); G.c.arc(G.X((a + b) / 2), G.Y(i + 1), 3, 0, Math.PI * 2); G.c.fill(); });
        for (let x = m - 15; x <= m + 15; x += 5) G.xtick(x);
        box.innerHTML = `<div class="ro-eq">${tex(`\\overline{x}-${z}\\tfrac{${s}}{\\sqrt{${n}}}\\le m\\le \\overline{x}+${z}\\tfrac{${s}}{\\sqrt{${n}}}`, true)}</div><div class="small">${fmt(`구간의 길이 $2\\times${z}\\times\\frac{${s}}{\\sqrt{${n}}}\\approx${num(2 * h, 2)}$`)}</div>
          <div class="small">${fmt(tot ? `지금까지 구간 ${tot}개 중 ${hit}개(${num((hit / tot) * 100, 1)}%)가 m 을 품었습니다.` : "버튼을 눌러 표본을 뽑아 보세요.")}</div>
          <div class="small muted">${fmt(`구간은 뽑을 때마다 움직이고 m 은 고정입니다. '${lv.get() === "1.96" ? 95 : 99}% 신뢰'는 이렇게 만든 구간 중 약 ${lv.get() === "1.96" ? 95 : 99}%가 m 을 품는다는 뜻. 신뢰도를 올리면 구간이 길어지고, n 을 4배로 하면 길이가 절반이 됩니다.`)}</div>`;
      };
      redraw.add(draw); sn.on(() => { ivs = []; draw(); }); lv.on(() => { ivs = []; draw(); }); draw();
    },
  };

  // ---------- 준비 단계 카드 (중학 · 공통수학1 · 대수) ----------
  async function renderPrep(id) {
    const idx = await loadIndex();
    const cards = (await loadPrep()).cards || [];
    const c = cards.find((x) => x.id === id);
    if (!c) throw new Error(`준비 카드 없음: ${id}`);
    redraw.clear();
    const ch = idx.chapters.find((x) => x.id === c.chapter);
    const same = cards.filter((x) => x.chapter === c.chapter);
    const k = same.indexOf(c);
    const units = allUnits(idx);
    view.innerHTML = `
      <a class="crumb" href="#/">← 전체 단원</a>
      <div class="cat-top"><div class="muted small">${esc(ch?.no || "")}. ${esc(ch?.title || "")} · 준비 단계 ${k + 1}/${same.length}</div>
        <h2>${esc(c.title)} <span class="pill gray">${esc(c.grade || "")}</span></h2>
        <div class="one-line">${fmt(c.oneLine)}</div></div>
      <article class="card sec root">
        <div class="note-head"><span class="pill">핵심 한 장</span></div>
        <div class="body">${paras(c.core)}</div>
        ${c.formula ? `<div class="formula">${fmt(c.formula)}</div>` : ""}
        ${c.widget && feat("interactive") ? `<div class="wg" data-wg="${esc(c.widget.type)}" data-cfg="${esc(JSON.stringify(c.widget))}"></div>` : ""}
        ${c.table ? tableHtml(c.table) : ""}
        ${c.after?.length ? `<div class="body">${paras(c.after)}</div>` : ""}
      </article>
      <article class="card sec">
        <div class="note-head"><span class="pill">⏱ 3분 확인</span><button type="button" class="linkish" data-open-all>모두 보기</button></div>
        <ol class="drill">${(c.check || []).map((d) => `<li><button type="button" class="drill-q">${fmt(d.q)}</button><span class="drill-a" hidden>${fmt(d.a)}</span></li>`).join("")}</ol>
      </article>
      <article class="card sec grows">
        <div class="note-head"><span class="pill good">확률과 통계에서 이렇게 커진다</span></div>
        <div class="body">${paras(c.grows)}</div>
        <div class="q-actions">${(c.links || []).map((l) => `<a class="btn small ghost" href="${esc(l.url)}" target="_blank" rel="noopener">${esc(l.label)} ↗</a>`).join("")}${(c.units || []).map((uid) => { const u = units.find((x) => x.id === uid); return u ? (u.status === "ready" ? `<a class="btn small" href="#/u/${esc(uid)}">${esc(u.title)} →</a>` : `<span class="pill gray">${esc(u.title)} (준비 중)</span>`) : ""; }).join("")}</div>
        ${rateBar(c.id, c.id)}
      </article>
      <div class="pager">
        ${k > 0 ? `<a class="btn ghost" href="#/p/${esc(same[k - 1].id)}">← ${esc(same[k - 1].title)}</a>` : "<span></span>"}
        ${k < same.length - 1 ? `<a class="btn" href="#/p/${esc(same[k + 1].id)}">${esc(same[k + 1].title)} →</a>` : (() => { const u = units.find((x) => x.id === (c.units || [])[0]); return u && u.status === "ready" ? `<a class="btn" href="#/u/${esc(u.id)}">${esc(u.title)} 시작 →</a>` : `<a class="btn" href="#/">전체 단원으로</a>`; })()}
      </div>`;
    view.querySelectorAll(".wg").forEach((el) => {
      const fn = WIDGETS[el.dataset.wg];
      if (fn) { try { fn(el, JSON.parse(el.dataset.cfg)); } catch (e) { el.textContent = `그래프 오류: ${e.message}`; } }
    });
    const all = view.querySelector("[data-open-all]");
    const check = () => { if (![...view.querySelectorAll(".drill-a")].some((a) => a.hidden)) prepSeen.put(c.id); };
    all.addEventListener("click", () => {
      view.querySelectorAll(".drill-a").forEach((a) => { a.hidden = false; });
      view.querySelectorAll(".drill-q").forEach((q) => q.classList.add("open"));
      check();
    });
    view.querySelectorAll(".drill-q").forEach((q) => q.addEventListener("click", () => setTimeout(check, 0)));
  }

  // ---------- 질문하기 ----------
  function renderAsk(params) {
    const ref = params.get("ref") || "";
    const url = feedbackUrl(ref);
    view.innerHTML = `<h2>질문하기</h2>
      <div class="card">
        <p>이해가 안 되는 설명, 학교에서 배운 것과 달라 보이는 내용, 설명이 더 필요한 개념을 올려 주세요.</p>
        <ul class="small"><li>교과서·프린트 사진을 올려도 됩니다.</li><li>'어디까지는 이해했고 어디서부터 막혔는지' 적어 주면 그 부분을 보충합니다.</li></ul>
        ${ref ? `<p class="small muted">자동으로 채워지는 정보: <b>${esc(ref)}</b></p>` : ""}
        ${url ? `<a class="btn" style="width:100%" href="${esc(url)}" target="_blank" rel="noopener">올리기 화면 열기</a>`
          : `<div class="notice">아직 올리기 채널이 연결되지 않았습니다 (data/site-config.json).</div>`}
      </div>`;
  }

  // ---------- 공통 클릭 ----------
  document.addEventListener("click", (e) => {
    const q = e.target.closest(".drill-q");
    if (q) { const a = q.nextElementSibling; a.hidden = !a.hidden; q.classList.toggle("open", !a.hidden); return; }
    const b = e.target.closest(".rate button");
    if (b && !b.disabled) {
      const bar = b.closest(".rate");
      sendRating(bar.dataset.cat, bar.dataset.item, /더/.test(b.dataset.v) ? "요청" : "평가", b.dataset.v);
      bar.querySelectorAll("button").forEach((x) => { x.disabled = true; });
      b.classList.add("on");
      bar.querySelector(".sent").hidden = false;
      return;
    }
    const sc = e.target.closest("[data-scroll]");
    if (sc) pendingScroll = sc.dataset.scroll;
  }, true);
  let pendingScroll = "";

  // ---------- 라우터 ----------
  async function route() {
    const raw = location.hash.replace(/^#/, "") || "/";
    const [path, qs] = raw.split("?");
    const parts = path.split("/").filter(Boolean);
    try {
      const idx = await loadIndex();
      $("#builtAt").textContent = idx.updated ? `내용 업데이트 ${idx.updated}` : "";
      if (parts[0] === "u" && parts[1]) await renderUnit(parts[1], parts[2] || "why");
      else if (parts[0] === "p" && parts[1]) await renderPrep(parts[1]);
      else if (parts[0] === "review") await renderReview();
      else if (parts[0] === "ask") renderAsk(new URLSearchParams(qs || ""));
      else await renderHome(idx);
    } catch (err) {
      view.innerHTML = `<p class="notice">내용을 불러오지 못했습니다. 잠시 뒤 새로고침해 주세요.<br><span class="small">${esc(err.message)}</span></p>`;
    }
    const target = pendingScroll && document.getElementById(pendingScroll);
    pendingScroll = "";
    if (target) target.scrollIntoView({ block: "start" }); else window.scrollTo(0, 0);
  }
  let started = false;
  function start() {
    window.SITE_CONFIG = bundle ? bundle.config : window.SITE_CONFIG;
    prep = null;
    $("#lock").hidden = true;
    $("#app").hidden = false;
    $("#lockBtn").hidden = !enc;
    if (!started) { window.addEventListener("hashchange", route); started = true; }
    route();
  }
  async function boot() {
    $("#lockForm").addEventListener("submit", unlock);
    $("#lockBtn").addEventListener("click", lockNow);
    const r = await fetch("data/content.enc", { cache: "no-cache" }).catch(() => null);
    if (r && r.ok) {
      enc = await r.json();
      if (await tryStoredKey()) start(); else showLock("");
    } else {
      window.SITE_CONFIG = await getJSON("data/site-config.json").catch(() => ({}));
      start();
    }
  }
  boot();
})();
