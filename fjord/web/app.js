"use strict";
const $ = (id) => document.getElementById(id);
const fmt = (n) => n.toLocaleString("en-GB");
const pct = (n, total) => (total ? ((100 * n) / total).toFixed(1) + "%" : "0%");
const bytes = (n) =>
  n < 1024
    ? n + " B"
    : n < 1048576
      ? (n / 1024).toFixed(1) + " KiB"
      : n < 1073741824
        ? (n / 1048576).toFixed(1) + " MiB"
        : (n / 1073741824).toFixed(2) + " GiB";
const date = (m, day = true) =>
  new Date(m * 60000).toLocaleString("en-GB", {
    timeZone: "Europe/Copenhagen",
    ...(day ? { day: "numeric", month: "short" } : {}),
    hour: "2-digit",
    minute: "2-digit",
  });
const names = new Intl.DisplayNames(["en"], { type: "region" });
const country = (code) =>
  /^[A-Z]{2}$/.test(code) ? names.of(code) : "Unknown";
const label = (s) => (s === "xn--lverden-p1a.dk" ? "ølverden.dk" : s);
const esc = (s) =>
  String(s).replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");
const params = new URLSearchParams(location.search);
let span = +params.get("span") || 1440,
  site = params.get("site") || "",
  metric = "requests",
  data,
  world,
  serial = 0;
if (![-1, 60, 1440, 10080, 43200].includes(span)) span = 1440;
const menu = {
  visits: "Human visits",
  requests: "Requests",
  views: "Page views",
  bytes: "Bandwidth",
  bots: "Bot requests",
  errors: "HTTP errors",
};
const val = (o) => (metric === "errors" ? o.client + o.server : o[metric]);
const display = (n) => (metric === "bytes" ? bytes(n) : fmt(n));
function chart() {
  if (!data) return;
  const since = metric === "visits" ? data.tracking : data.started;
  const width = $("plot").clientWidth,
    height = $("plot").clientHeight;
  const values = data.series.map(val),
    max = Math.max(...values, 1);
  const unit = Math.max(1, Math.pow(10, Math.floor(Math.log10(max / 4))));
  const top = Math.max(4, 4 * Math.ceil(max / (4 * unit)) * unit);
  const left = metric === "bytes" ? 78 : 43,
    bottom = height - 26,
    step = (width - left) / values.length;
  const stroke = metric === "errors" ? "#d65160" : "#117774";
  let markup = "";
  for (let n = 0; n <= 4; n++) {
    const y = bottom - ((bottom - 9) * n) / 4;
    markup +=
      '<path d="M' +
      left +
      " " +
      y +
      "H" +
      width +
      '" stroke="#e2edeb"/><text x="' +
      (left - 7) +
      '" text-anchor="end" y="' +
      (y + 4) +
      '">' +
      (metric === "bytes"
        ? bytes((top * n) / 4)
        : Intl.NumberFormat("en", { notation: "compact" }).format(
            (top * n) / 4,
          )) +
      "</text>";
  }
  const ticks = width < 480 ? 3 : 5;
  for (let i = 0; i < ticks; i++) {
    const pos = i / (ticks - 1),
      m = data.start + Math.round(pos * (data.at - data.start));
    markup +=
      '<text x="' +
      (left + pos * (width - left)) +
      '" y="' +
      (height - 4) +
      '" text-anchor="' +
      (i === 0 ? "start" : i === ticks - 1 ? "end" : "middle") +
      '">' +
      (i === ticks - 1
        ? "Now"
        : date(m, span === -1 || span > 1440).slice(0, span === -1 || span > 1440 ? 6 : 5)) +
      "</text>";
  }
  values.forEach((v, i) => {
    const h = v ? Math.max(3, ((bottom - 9) * v) / top) : 0,
      x = left + step * i;
    const observed = data.start + (i + 1) * data.step > since;
    markup +=
      '<g data-i="' +
      i +
      '"><rect x="' +
      (x + step * 0.12) +
      '" y="' +
      (bottom - (h || 2)) +
      '" width="' +
      step * 0.76 +
      '" height="' +
      (h || 2) +
      '" fill="' +
      (h ? stroke : observed ? "#abdad3" : "#eaf1f1") +
      '" rx="2"/><rect x="' +
      x +
      '" y="0" width="' +
      step +
      '" height="' +
      bottom +
      '" fill="transparent"/></g>';
  });
  $("plot").innerHTML =
    '<svg role="img" aria-label="' +
    menu[metric] +
    ' over time" viewBox="0 0 ' +
    width +
    " " +
    height +
    '">' +
    markup +
    '</svg><div class="tip" hidden></div>';
  const tip = $("plot").lastChild;
  $("plot").onpointermove = (e) => {
    const g = e.target.closest("[data-i]");
    if (!g) {
      tip.hidden = true;
      return;
    }
    const i = +g.dataset.i,
      m = data.start + data.step * i;
    tip.textContent =
      date(m) +
      " · " +
      (m + data.step <= since
        ? "Before collection"
        : display(values[i]));
    tip.hidden = false;
    tip.style.left =
      Math.max(
        0,
        Math.min(
          width - tip.offsetWidth,
          left + i * step - tip.offsetWidth / 2,
        ),
      ) + "px";
  };
  $("plot").onpointerleave = () => (tip.hidden = true);
  $("metric").textContent = menu[metric];
  $("interval").textContent =
    "Per " +
    (data.step >= 60 && data.step % 60 === 0
      ? data.step / 60 + " hours"
      : data.step === 1
        ? "minute"
        : data.step + " minutes");
  $("period").textContent =
    date(data.start) + " – " + date(data.at, span === -1 || span >= 1440);
  $("recent").textContent = fmt(data.recent) + " requests in 5 min";
}
function map() {
  if (!world || !data) return;
  const counts = Object.fromEntries(data.groups.country || []);
  const max = Math.max(1, ...Object.values(counts));
  $("countryNote").textContent =
    fmt(Object.keys(counts).filter((k) => k !== "??").length) + " countries";
  let paths = "",
    points = "";
  for (const [code, [d, x, y]] of Object.entries(world)) {
    const n = counts[code] || 0,
      title = esc(country(code) + " · " + fmt(n) + " views");
    paths +=
      '<path d="' +
      d +
      '" stroke="white" stroke-width="1" fill="' +
      (n ? "#0b7879" : "#dae6e7") +
      '" fill-opacity="' +
      (n ? 0.45 + 0.55 * Math.sqrt(n / max) : 1) +
      '"><title>' +
      title +
      "</title></path>";
    if (n)
      points +=
        '<circle cx="' +
        x +
        '" cy="' +
        y +
        '" r="' +
        (7 + Math.sqrt(n / max) * 9) +
        '" fill="#135b68" stroke="white" stroke-width="3"><title>' +
        title +
        "</title></circle>";
  }
  $("map").innerHTML =
    '<svg role="img" aria-label="World map of page views" viewBox="0 0 1440 675">' +
    paths +
    points +
    "</svg>";
  $("map").onpointerover = (e) => {
    const title = e.target.closest("circle,path")?.querySelector("title");
    if (title) $("hover").textContent = title.textContent;
  };
}
const table = (heads, rows) =>
  "<table><thead><tr>" +
  heads.map((h) => "<th>" + h + "</th>").join("") +
  "</tr></thead><tbody>" +
  rows
    .map((r) => "<tr>" + r.map((v, i) => `<td data-label="${esc(heads[i])}">${v}</td>`).join("") + "</tr>")
    .join("") +
  "</tbody></table>";
let group = "Likely human";
function renderAgents() {
  const groups = data.groups;
  const total = (key) =>
    (groups[key] || []).reduce((sum, entry) => sum + entry[1], 0);
  for (const button of $("agentFilters").children) {
    button.dataset.label ||= button.textContent;
    button.textContent =
      button.dataset.label + " · " + fmt(total(button.value));
    button.setAttribute("aria-pressed", button.value === group);
  }
  $("agentTitle").textContent = group === "Likely human" ? "Human page views by browser" : "Requests by agent";
  const entries = groups[group] || [];
  $("agentCounts").innerHTML =
    entries
      .map(
        ([agent, count]) =>
          '<div class="item" style="--p:' +
          pct(count, total(group)) +
          '"><span>' +
          esc(agent) +
          "</span><b>" +
          fmt(count) +
          "</b></div>",
      )
      .join("") || '<div class="empty">No matching requests</div>';
  const rows = data.agents[group] || [];
  $("agentRows").innerHTML = rows.length
    ? table(
        ["Time", "Agent", "Site", "Country", "Request", "Status", "Hits"],
        rows.map(([m, h, [agent, cc, method, path, code], n]) => [
          date(m, true),
          esc(agent),
          esc(label(h)),
          cc === null ? "—" : esc(country(cc)),
          method === null ? '<span class="muted">Earlier count only</span>' : esc(method + " " + path),
          '<span class="' +
            (code >= 400 ? "hot" : "") +
            '">' +
            (code === null ? "—" : esc(code)) +
            "</span>",
          fmt(n),
        ]),
      )
    : '<div class="empty">No request details for this period</div>';
}
$("agentFilters").onclick = (e) => {
  if (e.target.value && data) {
    group = e.target.value;
    renderAgents();
  }
};
const eventNames = {
  company:"Company link",project:"Project link",website:"Hosted website",social:"Social link",contact:"Contact",
  searchExit:"Exit after search", year:"Year selected", search:"Search used", sector:"Industry filter", chart:"Chart opened",
  breakdown:"Breakdown changed", detail:"Row details", csv:"CSV export", method:"Methodology",
  trade:"Trade", energy:"Energy", ports:"Ports", directory:"Company directory",
  law:"Criminal code", violence:"Violence", counts:"Counts & percentages", cohort:"Population group",
  replay:"Lineup replay", compare:"Country year changed", countrySearch:"Country search",
  countries:"Country list toggled", countryCsv:"Country CSV", map:"Map interaction", style:"Beer style opened",
  filter:"Explorer filters", tourStart:"Tour started", tourFinish:"Tour completed",
  save:"Tour save toggled", share:"Journey shared", flavour:"Tour view changed", tree:"Style tree"
};
$("toggleBreakdown").onclick = () => {
  const panel = $("engagementDetails");
  panel.hidden = !panel.hidden;
  $("toggleBreakdown").setAttribute("aria-expanded", String(!panel.hidden));
};
function engagement(){
  const totals = {}, tabs = data.liveTabs;
  const sum = (o,k) => o[k]||0;
  for (const events of Object.values(data.engagement))
    for (const [k,v] of Object.entries(events)) totals[k]=sum(totals,k)+v;
  const n = k=>sum(totals,k), live=Object.values(tabs).reduce((a,b)=>a+b,0);
  const ratio=(a,b)=>b?pct(a,b):"—";
  const seconds=n("active5")*5;
  const duration = s => s < 60 ? s+"s" : Math.floor(s/60)+"m "+s%60+"s";
  const cards = [
    ["Active tabs", fmt(live)],
    ["Page loads", fmt(n("page"))],
    ["Interaction rate", ratio(n("interaction"),n("page"))],
    ["Active time", duration(seconds)],
    ["Return visits", fmt(n("return"))],
    ["Browser errors", fmt(n("error")+n("rejection"))]
  ];
  $("engagementCards").innerHTML = cards.map(([title,value]) =>
    `<div><dt>${title}</dt><dd>${esc(value)}</dd></div>`).join("");
  $("engagementSites").innerHTML = table(
    ["Website", "Active tabs", "Loads", "With action", "Visits", "Rejections"],
    data.sites.filter(([h]) => !site || h===site).map(([h]) => {
      const events = data.engagement[h] || {};
      return [esc(label(h)), fmt(sum(tabs,h)), ...["page","interaction","session","rejection"].map(k=>fmt(sum(events,k)))];
    })
  );
  $("engagementNote").textContent =
    "Active tabs cover the last 45 seconds. Interaction rate is the share of loads with a feature action. Active time combines all tabs. Browser errors include unhandled promise rejections.";
  const ranked=Object.entries(totals).sort((a,b)=>b[1]-a[1]);
  function bars(id,rows,denominator){
    const scale=denominator||rows[0]?.[1]||1;
    $(id).innerHTML=rows.map(([name,count])=>
      `<div class="item" style="--p:${pct(Math.min(scale,count),scale)}"><span>${esc(name)}</span><b>${fmt(count)}</b>${denominator?'<small>'+ratio(count,denominator)+'</small>':""}</div>`
    ).join("")||'<p class="muted">No opted-in events in this period.</p>';
  }
  bars("features",ranked.filter(([k])=>eventNames[k]).map(([k,v])=>[eventNames[k],v]));
  bars("journeys",ranked.filter(([k])=>k.includes(">")).map(([k,v])=>[k.split(">").map(a=>eventNames[a]).join(" → "),v]));
  bars("depth",n("page")?[25,50,75,100].map(d=>[d+"% scrolled",n("scroll"+d)]):[],n("page"));
  $("styleGroup").hidden=!!site && site!=="xn--lverden-p1a.dk";
  bars("beerStyles",ranked.filter(([k])=>k.startsWith("style:")).map(([k,v])=>[k.slice(6).replaceAll("-"," "),v]));
  $("tourRate").textContent=fmt(n("tourFinish"))+" completions · "+fmt(n("tourStart"))+" starts";
}

function render() {
  const t = data.total,
    errors = t.client + t.server;
  $("live").textContent = data.connected
    ? "Live · " + date(data.at, false)
    : "Feed offline";
  $("live").classList.toggle("on", data.connected);
  $("alert").hidden = data.connected && !data.dropped;
  $("alert").textContent =
    (data.connected ? "" : "No connection to Caddy. ") +
    (data.dropped ? fmt(data.dropped) + " records dropped since restart." : "");
  $("subtitle").textContent =
    (site ? label(site) : data.sites.length + " websites") +
    " · Copenhagen time · Refreshes every 15s";
  $("site").innerHTML =
    '<option value="">All websites</option>' +
    data.sites
      .map(
        ([host]) =>
          '<option value="' + esc(host) + '">' + esc(label(host)) + "</option>",
      )
      .join("");
  $("site").value = site;
  for (const b of $("ranges").children)
    b.setAttribute("aria-pressed", +b.value === span);
  $("visitNote").textContent = "Likely human · " + fmt(t.humanViews) +
    " qualifying page views · New visit after 30 min idle · Tracked since " + date(data.tracking);
  const stats = {
    visits: [t.visits, "Estimated sessions"],
    requests: [t.requests, "All HTTP responses"],
    views: [t.views, "≈ " + fmt(data.visitors) + " visitor-days"],
    bytes: [bytes(t.bytes), "Response bodies"],
    bots: [t.bots, pct(t.bots, t.requests) + " of requests"],
    errors: [errors, t.client + " × 4xx · " + t.server + " × 5xx"],
  };
  $("metrics").innerHTML = Object.entries(stats)
    .map(
      ([k, [v, detail]]) =>
        '<button class="stat" data-key="' +
        k +
        '" aria-pressed="' +
        (k === metric) +
        '">' +
        menu[k] +
        "<b>" +
        fmt(v) +
        "</b><small>" +
        detail +
        "</small></button>",
    )
    .join("");
  $("sites").innerHTML = table(
    ["Domain", "Visits", "Requests", "Views", "Errors"],
    [...data.sites]
      .sort((a, b) => b[1].requests - a[1].requests)
      .map(([h, s]) => [
        '<button data-site="' +
          esc(h) +
          '" aria-pressed="' +
          (site === h) +
          '">' +
          esc(label(h)) +
          '</button> <a class="ipJump" data-ips="' + esc(h) + '" href="#requests" aria-label="View IPs for ' + esc(label(h)) + '">IPs ↗</a>',
        fmt(s.visits),
        fmt(s.requests),
        fmt(s.views),
        '<span class="' +
          (s.client + s.server ? "hot" : "") +
          '">' +
          fmt(s.client + s.server) +
          "</span>",
      ]),
  );
  const clear = document.createElement("button");
  clear.textContent = "Show all websites";
  clear.dataset.site = "";
  if (site) $("sites").appendChild(clear);
  for (const key of [
    "country",
    "source",
    "page",
    "bot",
    "device",
    "browser",
    "status",
  ]) {
    const list = data.groups[key] || [],
      total = key === "bot" ? t.bots : key === "status" ? t.requests : t.views;
    $(key).innerHTML =
      list
        .map(
          ([name, n]) =>
            '<div class="item" style="--p:' +
            pct(n, total) +
            '"><span title="' +
            esc(name) +
            '">' +
            esc(key === "country" ? country(name) : name) +
            "</span><b>" +
            fmt(n) +
            "</b><small>" +
            pct(n, total) +
            "</small></div>",
        )
        .join("") || '<div class="empty">No data in this period</div>';
  }
  engagement();
  $("requestScope").textContent = site ? label(site) : "All websites";
  $("advice").innerHTML = data.suggestions.map(item => `
    <article><div><b>${esc(label(item.site))}</b> · ${item.signal ? "Engagement" : item.path ? esc(item.path) : "Server errors"}
    <small>${fmt(item.count)} ${item.signal ? "observations" : "× " + (item.status || "5xx")}${item.last ? " · Last seen " + date(item.last) : ""}</small></div>
    <div>${esc(item.action)}</div>
    ${item.signal ? '<a href="#engagement" class="ipJump">Engagement ↓</a>' : `<a class="ipJump" data-ips="${esc(item.site)}" data-path="${esc(item.path)}" href="#requests">Saved IPs ↗</a>`}</article>`).join("") ||
    '<p class="muted">No outstanding issues from the monitored files or server errors in this period.</p>';
  renderAgents();
  $("health").textContent =
    "p95 response time " +
    (t.p95 === null ? "—" : t.p95 > 60000 ? "> 60 s" : "≤ " + t.p95 + " ms") +
    " · " +
    pct(errors, t.requests) +
    " errors · " +
    fmt(t.server) +
    " server errors";
  $("events").innerHTML = data.errors.length
    ? table(
        ["When", "Website", "Code", "Path", "Hits"],
        data.errors.map(([m, h, v, n]) => [
          date(m, span === -1 || span > 1440),
          esc(label(h)),
          '<span class="hot">' + esc(v.slice(0, 3)) + "</span>",
          esc(v.slice(4)),
          fmt(n),
        ]),
      )
    : '<div class="empty">No HTTP errors in this period</div>';
  $("foot").textContent =
    "Collecting since " +
    date(data.started) +
    " · Fjord";
  chart();
  map();
}
let requestVersion = 0, pageIndex = 0, anchor = 0, lastQuery = "", searchTimer;
const clock = new Intl.DateTimeFormat("en-GB", {
  timeZone: "Europe/Copenhagen", dateStyle: "medium", timeStyle: "medium",
});
function renderRequests(result) {
  const grouped = $("requestMode").value === "ips";
  const first = pageIndex * 100;
  const count = result.rows.length;
  $("matches").textContent = count ? (first+1)+"–"+(first+count)+(grouped?" IPs":" requests") : "";
  $("hideLabel").textContent = result.viewerKnown ? "Hide my IP & Fjord checks" : "Hide Fjord checks";
  $("prevRows").disabled = pageIndex === 0;
  $("nextRows").disabled = !result.more;
  $("requestList").innerHTML = result.rows.map(r => {
    const meta = esc(country(r.country))+" · "+clock.format(r.time * 1000);
    return `<article>
      <div><button class="peer" data-peer="${esc(r.ip)}">${esc(r.ip)}</button><small>${meta}</small></div>
      <div>${grouped ? `<b>${fmt(r.hits)} ${r.hits===1?"request":"requests"}</b> · ${fmt(r.siteCount)} ${r.siteCount===1?"site":"sites"}<small>Latest · ${esc(label(r.site))}</small>` :
        `<b class="${r.status >= 400 ? "hot" : ""}">${esc(r.status)}</b> ${esc(label(r.site))}<small>${esc(r.method)} ${esc(r.path)}</small>`}</div>
      <div><b>${esc(r.client)}</b> · ${esc(r.kind)}${!grouped && r.visitStart ? " · New visit" : ""}<small dir="auto">${esc(r.agent || "No user agent supplied")}</small></div>
    </article>`;
  }).join("") || '<div class="empty">No saved requests match these filters. Earlier aggregate hits may lack IP records.</div>';
}
async function loadRequests() {
  const version = ++requestVersion;
  if (!$("requests").open || document.hidden) {
    $("requestList").replaceChildren();
    $("matches").textContent = "";
    return;
  }
  const query = new URLSearchParams({site,span,mode:$("requestMode").value,
    kind:$("requestType").value,q:$("findRequest").value.trim(),hide:$("hideOwn").checked?"1":"0"});
  if (lastQuery !== query.toString()) {
    lastQuery = query.toString();
    pageIndex = 0;
    anchor = 0;
    $("requestList").replaceChildren();
  }
  query.set("page",pageIndex);
  if (pageIndex) query.set("until",anchor);
  try {
    const response = await fetch("/api/requests?" + query,
      {signal: AbortSignal.timeout(10000), redirect: "error"});
    if (!response.ok) throw Error();
    const result = await response.json();
    if (version !== requestVersion) return;
    anchor = result.until;
    renderRequests(result);
  } catch {
    if (version !== requestVersion) return;
    $("matches").textContent = "";
    $("requestList").textContent = "Could not load requests. Reload to reconnect.";
  }
}
$("requests").ontoggle = loadRequests;
$("findRequest").oninput = () => {
  clearTimeout(searchTimer);
  searchTimer=setTimeout(loadRequests,200);
};
for(const id of ["requestType","requestMode","hideOwn"]) $(id).onchange=loadRequests;
for(const [id,delta] of [["prevRows",-1],["nextRows",1]]) $(id).onclick=()=>{
  pageIndex=Math.max(0,pageIndex+delta);
  $("requestList").scrollTop=0;
  $("nextRows").disabled=$("prevRows").disabled=true;
  loadRequests();
};
let guard;
function renderSecurity() {
  const { status, events } = guard, now = Date.now() / 1000, state = $("guardState");
  const minutes = (t) => Math.round((now - t) / 60) + " min ago";
  const problem = !status ? "Not installed"
    : now - status.checked > 180 ? "Stopped: last check " + minutes(status.checked)
    : status.pending ? `${fmt(status.pending)} ${status.pending === 1 ? "alert" : "alerts"} waiting to be sent`
    : now - status.delivered > 300 ? "Cannot reach the alert relay" : "";
  state.textContent = problem || "Watching";
  state.classList.toggle("bad", !!problem);
  guardCharts();
  $("guardRows").innerHTML = eventTable(events.slice(0, 8));
  $("allEvents").hidden = !events.length;
  if ($("guardDialog").open) guardList();
}
const eventTable = (events) => events.length
  ? table(["Time", "Type", "Event"], events.map((e) =>
      [date(e.time / 60), e.level === "critical" ? '<strong class="tag">▲ Alert</strong>' : '<span class="tag">Log</span>', `<span class="eventText">${linkAddresses(esc(e.text))}</span>`]))
  : '<p class="muted">Nothing recorded yet.</p>';
const addressButton = (ip) => `<button class="peer" data-address="${esc(ip)}">${esc(ip)}</button>`;
const linkAddresses = (html) => html.replace(/(?<![\w.])\d{1,3}(\.\d{1,3}){3}(?![\w.]*\d)/g, addressButton);
const tryKinds = { ssh: "SSH", password: "Fjord, wrong password", code: "Fjord, right password but wrong code" };
const tryName = (user) => user ? esc(user) : '<span class="muted">Not given or unknown</span>';

// The full lists open in a dialog, a page at a time, so nothing has to scroll.
let guardView = "events", guardPageIndex = 0, guardIp = "", guardDetails = null, guardTrail = [];
const guardViews = {
  events: {
    title: "Latest events", note: "",
    rows: () => guard.events.filter((e) => !$("alertsOnly").checked || e.level === "critical"), show: eventTable,
  },
  blocked: {
    title: "Blocked addresses", note: "Blocked from SSH for 7 days after 5 failed logins in 24 hours. Your websites are not affected.",
    rows: () => guard.blocked || [], empty: "No addresses are blocked right now.",
    show: (rows) => table(["Address", "Country", "Blocked until"], rows.map(([ip, code, until]) => [addressButton(ip), esc(country(code)), date(until / 60)])),
  },
  allowed: {
    title: "Always allowed", note: "Never blocked, however often they fail. They still need an SSH key to log in. Addresses that have logged in before are never blocked either.",
    rows: () => guard.allowed || [], empty: "No addresses added yet.",
    show: (rows) => table(["Address", "Country", "Added"], rows.map(([ip, code, time]) => [addressButton(ip), esc(country(code)), date(time / 60)])),
  },
  signins: {
    title: "Failed Fjord sign-ins", note: "After 5 failures within 2 minutes, the sign-in page locks that user for 15 minutes.",
    rows: () => guard.signins || [], empty: "No failed sign-ins recorded.",
    show: (rows) => table(["Time", "Address", "Username", "What failed"], rows.map(([time, ip, code, user, kind]) =>
      [date(time / 60), addressButton(ip) + ` <small>${esc(country(code))}</small>`, tryName(user), kind === "code" ? '<strong class="tag">Code</strong>' : "Password"])),
  },
  address: {
    title: "", note: "", size: 6,
    rows: () => guardDetails?.tries || [], empty: "No single attempts are saved for this address.",
    show: (rows) => table(["Latest attempts", "Where", "Username"], rows.map(([time, user, kind]) => [date(time / 60), tryKinds[kind] || "", tryName(user)])),
  },
};
function guardList() {
  const view = guardViews[guardView], all = view.rows(), size = view.size || 8, lists = guardView === "blocked" || guardView === "allowed";
  guardPageIndex = Math.max(0, Math.min(guardPageIndex, Math.ceil(all.length / size) - 1));
  const first = guardPageIndex * size, page = all.slice(first, first + size);
  $("guardDialogTitle").textContent = view.title || guardIp;
  $("guardBack").hidden = !guardTrail.length;
  $("guardTabs").hidden = !lists || !guard.allowed;
  for (const tab of $("guardTabs").children) {
    const name = tab.dataset.view;
    tab.textContent = `${guardViews[name].title} (${fmt((guard[name] || []).length)})`;
    tab.setAttribute("aria-pressed", name === guardView);
  }
  $("alertsFilter").hidden = guardView !== "events";
  $("allowForm").hidden = guardView !== "allowed";
  $("guardNote").textContent = view.note;
  $("guardNote").hidden = !view.note;
  $("guardAddress").innerHTML = guardView === "address" ? addressDetails() : "";
  $("guardDialogRows").innerHTML = page.length ? view.show(page) : guardView === "address" && !guardDetails ? "" : `<p class="muted">${view.empty || "Nothing recorded yet."}</p>`;
  $("guardPage").textContent = all.length > size ? `${first + 1}–${first + page.length} of ${fmt(all.length)}` : "";
  $("guardPrev").hidden = $("guardNext").hidden = all.length <= size;
  $("guardPrev").disabled = !guardPageIndex;
  $("guardNext").disabled = first + size >= all.length;
}
function addressDetails() {
  const d = guardDetails;
  if (!d) return '<p class="muted">Loading…</p>';
  const times = (n) => `${fmt(n)} ${n === 1 ? "time" : "times"}`, v4 = !d.ip.includes(":");
  const [state, why] = d.until
    ? ["Blocked", `It failed to log in over SSH ${times(d.recent)} in the 24 hours up to ${date(d.since / 60)}. The limit is 5. The block ends ${date(d.until / 60)}.`]
    : d.allowed ? ["Always allowed", `Added ${date(d.allowed / 60)}. It is never blocked, but still needs an SSH key to log in.`]
    : d.accepted ? ["Not blocked", "It has logged in successfully before, so it is never blocked."]
    : d.unblocked ? ["Not blocked", d.recent ? `Unblocked here by hand. Since then it has failed to log in over SSH ${times(d.recent)}. The limit is 5.` : "Unblocked here by hand. It has not failed to log in over SSH since."]
    : ["Not blocked", d.recent ? `It failed to log in over SSH ${times(d.recent)} in the last 24 hours. The limit is 5.` : "It has not failed to log in over SSH in the last 24 hours."];
  const names = new Map();
  for (const [, user] of d.tries) if (user) names.set(user, (names.get(user) || 0) + 1);
  const favourites = [...names].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([n, c]) => `<span class="tag">${esc(n)}${c > 1 ? " × " + c : ""}</span>`).join(" ");
  const top = Math.max(1, ...d.days), today = Math.floor(Date.now() / 86400000);
  const bars = d.days.map((n, i) => {
    const h = n ? Math.max(3, (48 * n) / top) : 0;
    return `<g><title>${date((today - 29 + i) * 1440).replace(/,.*/, "")}: ${fmt(n)} failed</title><rect x="${i * 20}" y="0" width="20" height="50" fill="transparent"/><rect x="${i * 20 + 2}" y="${50 - h}" width="16" height="${h}" rx="2" fill="#117774"/></g>`;
  }).join("");
  const button = (action, text) => `<button data-action="${action}">${text}</button>`;
  const actions = !d.manage || !v4 ? "" : `<div class="guardActions">${d.until ? button("unblock", "Unblock for now") : ""}${d.allowed ? button("disallow", "Remove from always allowed") : button("allow", d.until ? "Unblock and always allow" : "Always allow")}</div>
    ${d.until ? '<p class="muted">Unblock for now starts counting from zero, so 5 new failures block it again. Always allow means it is never blocked.</p>' : ""}`;
  return `<p class="guardWhy"><span class="tag ${d.until ? "stop" : ""}">${state}</span> ${why}</p>${actions}
    <div class="guardFacts">${[["Failed SSH logins", fmt(d.failed)], ["Successful SSH logins", fmt(d.accepted)], ["Failed Fjord sign-ins", fmt(d.web)], ["Country", esc(country(d.country))],
      ["First seen", d.first ? date(d.first) : "—"], ["Last failed or logged in", d.tries[0] && d.tries[0][0] / 60 >= d.last ? date(d.tries[0][0] / 60) : d.last ? date(d.last) : "—"]].map(([a, b]) => `<div><span>${a}</span><b>${b}</b></div>`).join("")}</div>
    <h3>Failed attempts per day, last 30 days <small class="muted">max ${fmt(Math.max(...d.days))}</small></h3>
    <svg viewBox="0 0 600 51" preserveAspectRatio="none" height="56" role="img" aria-label="Failed attempts per day, ${fmt(sum(d.days, (n) => n))} in total"><path d="M0 50.5H600" stroke="#dce7e5"/>${bars}</svg>
    ${favourites ? `<p class="guardNames">Usernames tried lately: ${favourites}</p>` : ""}`;
}
function openGuard(view, ip = "") {
  if ($("guardDialog").open && view === "address") guardTrail.push([guardView, guardPageIndex, guardIp]);
  else guardTrail = [];
  showGuard(view, 0, ip);
  if (!$("guardDialog").open) $("guardDialog").showModal();
}
function showGuard(view, page, ip) {
  [guardView, guardPageIndex, guardIp, guardDetails] = [view, page, ip, null];
  guardSay("");
  guardList();
  if (view === "address") loadAddress();
}
function guardSay(text, bad = false) {
  $("guardMessage").textContent = text;
  $("guardMessage").hidden = !text;
  $("guardMessage").classList.toggle("bad", bad);
}
async function guardApi(query, method = "GET") {
  const r = await fetch("/api/address?" + new URLSearchParams(query), { method, headers: { "X-Fjord": "1" }, signal: AbortSignal.timeout(12000), redirect: "error" });
  if (!r.ok) throw Error("Fjord did not accept the request. Reload the page and try again.");
  const result = await r.json();
  if (result.error) throw Error(result.error);
  return result;
}
const guardError = (e) => /^(Fail|Network|signal|The op)/i.test(e.message) ? "Could not reach Fjord. Reload the page and try again." : e.message;
async function loadAddress() {
  const ip = guardIp;
  try {
    const details = await guardApi({ ip });
    if (guardView !== "address" || guardIp !== ip) return;
    guardDetails = details;
    guardList();
  } catch (e) {
    if (guardView === "address" && guardIp === ip) guardSay(guardError(e), true);
  }
}
async function guardChange(ip, action) {
  const buttons = $("guardDialog").querySelectorAll("[data-action], #allowForm button");
  buttons.forEach((b) => (b.disabled = true));
  try {
    await guardApi({ ip, action }, "POST");
    await loadSecurity();
    if (guardView === "address") await loadAddress();
    guardSay({ unblock: `${ip} is unblocked. It can be blocked again.`, allow: `${ip} is now always allowed.`, disallow: `${ip} is no longer on the always allowed list.` }[action]);
    return true;
  } catch (e) {
    guardSay(guardError(e), true);
  } finally {
    buttons.forEach((b) => (b.disabled = false));
  }
}
$("allEvents").onclick = () => openGuard("events");
$("security").addEventListener("click", (e) => {
  const at = (selector) => e.target.closest(selector);
  const address = at("[data-address]"), open = at("[data-open]"), action = at("[data-action]"), tab = at("[data-view]");
  if (address) openGuard("address", address.dataset.address);
  else if (open) openGuard(open.dataset.open);
  else if (action) guardChange(guardIp, action.dataset.action);
  else if (tab) showGuard(tab.dataset.view, 0, "");
  else if (at("#guardRows tbody tr") && !String(getSelection())) openGuard("events");
});
$("allowForm").onsubmit = async (e) => {
  e.preventDefault();
  if (await guardChange($("allowAddress").value.trim(), "allow")) $("allowAddress").value = "";
};
$("guardBack").onclick = () => showGuard(...guardTrail.pop());
$("closeGuard").onclick = () => $("guardDialog").close();
$("guardDialog").onclick = (e) => { if (e.target === $("guardDialog")) $("guardDialog").close(); };
for (const [id, by] of [["guardPrev", -1], ["guardNext", 1]]) $(id).onclick = () => { guardPageIndex += by; guardList(); };
// Name, color and column in the series.
const guardRows = [["Failed SSH logins", "#117774", 0], ["Failed Fjord sign-ins", "#117774", 3], ["Successful SSH logins", "#117774", 1], ["Alerts", "#d65160", 2]];
function guardCharts() {
  const { series, start, step, events, sources, countries, addresses, blocked, allowed } = guard;
  const total = (i) => sum(series, (b) => b[i]), last = events.find((e) => e.kind === "login" && / logged in from /.test(e.text));
  $("guardStats").innerHTML = [
    ["Failed SSH logins", fmt(total(0)), `from ${fmt(addresses)} addresses`],
    ["Successful SSH logins", fmt(total(1)), last ? "Latest " + date(last.time / 60) : "None recorded"],
    ["Alerts", fmt(total(2)), total(2) ? "Sent to Signal" : "Nothing critical"],
  ].map(([a, b, c]) => `<div><span>${a}</span><b>${b}</b><small>${esc(c)}</small></div>`).join("") +
    `<div><span>Failed Fjord sign-ins</span><b>${fmt(total(3))}</b><small>${allowed ? '<button class="peer" data-open="signins">See sign-ins</button>' : "Not tracked yet"}</small></div>
    <div><span>Blocked now</span><b>${blocked ? fmt(blocked.length) : "—"}</b><small>${blocked ? '<button class="peer" data-open="blocked">See addresses</button>' : "Blocking is not active"}</small></div>`;
  // One row per measure with its own scale: attempts would flatten the others.
  const width = Math.max(280, $("guardTime").clientWidth), row = 78, slot = width / series.length, bar = Math.min(24, slot - 2);
  let svg = "";
  guardRows.forEach(([name, color, column], r) => {
    const base = r * row + 66, max = Math.max(1, ...series.map((b) => b[column]));
    svg += `<text x="0" y="${base - 54}" class="name">${name}</text><text x="${width}" y="${base - 54}" text-anchor="end">max ${fmt(Math.max(...series.map((b) => b[column])))} per bar</text><path d="M0 ${base}H${width}" stroke="#dce7e5"/>`;
    series.forEach((b, i) => {
      const h = b[column] ? Math.max(3, (44 * b[column]) / max) : 0, x = i * slot + (slot - bar) / 2, c = Math.min(4, h, bar / 2);
      if (h) svg += `<path fill="${color}" d="M${x} ${base}v${c - h}q0 ${-c} ${c} ${-c}h${bar - 2 * c}q${c} 0 ${c} ${c}v${h - c}z"/>`;
    });
  });
  const height = guardRows.length * row + 14, days = step > 60;
  [0, 0.5, 1].forEach((p) => { svg += `<text x="${p * width}" y="${height - 2}" text-anchor="${["start", "middle", "end"][p * 2]}">${p === 1 ? "Now" : date(start + p * series.length * step, true).replace(days ? /,.*/ : "", "")}</text>`; });
  series.forEach((_, i) => { svg += `<rect data-i="${i}" x="${i * slot}" width="${slot}" height="${height - 14}" class="hit"/>`; });
  $("guardTime").innerHTML = `<svg viewBox="0 0 ${width} ${height}" height="${height}" role="img" aria-label="${guardRows.map(([n, , column]) => `${n}: ${total(column)}`).join(", ")}">${svg}</svg>`;
  $("guardHover").textContent = "Point to a bar for details";
  const bars = (id, list) => {
    const top = Math.max(1, ...list.map((l) => l[1]));
    $(id).innerHTML = list.map(([name, n, note, stopped, link]) => `<div style="--w:${(100 * n) / top}%"><span>${link ? addressButton(name) : esc(name)}${note ? ` <small>${esc(note)}</small>` : ""}${stopped ? ' <span class="tag">Blocked</span>' : ""}</span><b>${fmt(n)}</b><i></i></div>`).join("") || '<p class="muted">No failed logins in this period</p>';
  };
  bars("guardCountries", countries.map(([code, n]) => [country(code), n]));
  bars("guardSources", sources.map(([ip, code, n, stopped]) => [ip, n, country(code), stopped, true]));
}
const sum = (list, value) => list.reduce((t, x) => t + value(x), 0);
$("guardTime").onpointerover = (e) => {
  const i = e.target.dataset?.i;
  if (i === undefined) return;
  const from = guard.start + i * guard.step;
  $("guardHover").textContent = `${date(from)} to ${date(from + guard.step, guard.step >= 1440)}: ` + guardRows.map(([n, , column]) => `${fmt(guard.series[i][column])} ${n[0].toLowerCase() + n.slice(1)}`).join(" · ");
};
window.addEventListener("resize", () => guard && guardCharts());
async function loadSecurity() {
  try {
    const r = await fetch("/api/security?span=" + span, { signal: AbortSignal.timeout(10000), redirect: "error" });
    if (!r.ok) throw Error();
    guard = await r.json();
    renderSecurity();
  } catch {
    $("guardState").textContent = "Could not load security events";
    $("guardState").classList.add("bad");
  }
}
$("alertsOnly").onchange = () => { guardPageIndex = 0; guardList(); };
async function load() {
  loadRequests();
  loadSecurity();
  const seq = ++serial,
    q = new URLSearchParams({ site, span });
  history.replaceState(null, "", "/?" + q + location.hash);
  try {
    const r = await fetch("/api?" + q, { signal: AbortSignal.timeout(12000) });
    if (!r.ok) throw Error();
    const report = await r.json();
    if (seq !== serial) return;
    const first = !data;
    data = report;
    render();
    if (first && location.hash)
      document.getElementById(location.hash.slice(1))?.scrollIntoView();
  } catch (e) {
    if (seq === serial) {
      $("live").textContent = "Disconnected";
      $("live").classList.remove("on");
      $("alert").hidden = false;
      $("alert").textContent = "Refresh failed. Reload the page to reconnect or sign in.";
      console.error(e);
    }
  }
}
$("metrics").onclick = (e) => {
  const b = e.target.closest("button");
  if (b) {
    metric = b.dataset.key;
    for (const m of $("metrics").children)
      m.setAttribute("aria-pressed", b === m);
    chart();
  }
};
$("ranges").onclick = (e) => {
  if (e.target.value) {
    span = +e.target.value;
    load();
  }
};
$("site").onchange = (e) => {
  site = e.target.value;
  load();
};
$("sites").onclick = (e) => {
  if (e.target.dataset.site !== undefined) {
    site = e.target.dataset.site;
    load();
  }
};
$("reload").onclick = load;
window.addEventListener("resize", chart);
function nav() {
  if (location.hash === "#requests") $("requests").open = true;
  for (const a of document.querySelectorAll("nav a"))
    a.classList.toggle("active", a.hash === (location.hash || "#overview"));
}
document.addEventListener("click", e => {
  const jump = e.target.closest('a[href="#requests"]');
  if (!jump) return;
  $("findRequest").value = jump.dataset.path || "";
  $("requestType").value = "";
  $("requests").open = true;
  if (jump.dataset.ips) {
    site = jump.dataset.ips;
    $("requestList").replaceChildren();
    load();
  } else loadRequests();
});
$("requestList").onclick = e => {
  if (!e.target.dataset.peer) return;
  $("findRequest").value = e.target.dataset.peer;
  $("requestMode").value = "rows";
  loadRequests();
};
window.onhashchange = nav;
nav();
fetch("/world.json")
  .then((r) => r.json())
  .then((w) => {
    world = w;
    map();
  });
load();
setInterval(() => {
  if (!document.hidden) load();
}, 15000);
document.onvisibilitychange = () => {
  if (document.hidden) loadRequests();
  if (!document.hidden) load();
};
