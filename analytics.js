"use strict";

const spendingPeriods = new Map([
  ["all", "All time"], ["month", "This month"], ["last", "Last month"], ["year", "This year"]
]);
const categoryColors = {
  general: "#637b88", food: "#e29363", groceries: "#278777", rent: "#9276b8",
  utilities: "#c6a04a", transport: "#588ac3", travel: "#48a9b0",
  entertainment: "#c579a1", shopping: "#bb775d", health: "#77a263", gifts: "#9d8195"
};
const monthIndex = iso => Number(iso.slice(0, 4)) * 12 + Number(iso.slice(5, 7)) - 1;

// Match whole names. Product lines with different purposes get their own
// entries, and a bill naming several merchants keeps its original identity.
const merchantNames = [
  ["Vons", "groceries", /\bvons\b/],
  ["Smart & Final", "groceries", /\bsmart\s*(?:&|and|'?n'?)\s*final\b/],
  ["Super King", "groceries", /\bsuper\s*king(?:\s+markets?)?\b/],
  ["Trader Joe’s", "groceries", /\btrader\s+joe'?s\b/],
  ["Ralphs", "groceries", /\bralph'?s\b/],
  ["Whole Foods", "groceries", /\bwhole\s+foods\b/],
  ["ALDI", "groceries", /\baldi\b/],
  ["Amazon Fresh", "groceries", /\bamazon\s+fresh\b/],
  ["Prime Video", "entertainment", /\b(?:amazon\s+)?prime\s+video\b/],
  ["Amazon Prime", "shopping", /\bamazon\s+prime\b(?!\s+video\b)/],
  ["Amazon", "shopping", /\bamazon\b(?!\s+(?:fresh|prime)\b)/],
  ["Dollar Tree", "shopping", /\bdol{1,2}[ae]r[\s-]+tree\b/],
  ["Costco Gas", "transport", /\bcostco\s+(?:gas(?:oline)?|fuel)\b/],
  ["Costco", "shopping", /\bcostco\b(?!\s+(?:gas(?:oline)?|fuel)\b)/],
  ["Target", "shopping", /^target(?:$|\s+(?:run|receipt|order|shopping)\b)/],
  ["Walmart", "shopping", /\bwal[\s-]*mart\b/],
  ["Uber Eats", "food", /\buber\s*eats\b/],
  ["Uber", "transport", /\buber\b(?!\s*eats\b)/],
  ["Lyft", "transport", /\blyft\b/],
  ["RTC Las Vegas", "transport", /\brtc\s+las\s+vegas\b/],
  ["ARCO", "transport", /\barco\s+(?:gas(?:oline)?|fuel)\b|^arco$/],
  ["LADWP", "utilities", /\bladwp\b/],
  ["Conservice", "utilities", /\bconservice\b/],
  ["DoorDash", "food", /\bdoor\s*dash\b/],
  ["Starbucks", "food", /\bstarbucks\b/],
  ["Domino’s", "food", /\bdomino'?s\b/],
  ["In-N-Out", "food", /^in[\s-]*(?:&|n)[\s-]*out(?:\s+burgers?)?$/],
  ["Taco Bell", "food", /\btaco\s+bell\b/],
  ["Salsa & Beer", "food", /^salsa\s+(?:and|&)\s+beer$/],
  ["Himalayan Momos", "food", /\bhimal(?:ayan|ian)\s+momos?\b/],
  ["Delhi Spicy Land", "food", /\bd[ei]lhi\s+spicy\s+land\b/],
  ["RT Kitchen", "food", /\brt\s+kitchen\b/],
  ["Airbnb", "travel", /\bairbnb\b/],
  ["Netflix", "entertainment", /\bnetflix\b/],
  ["Spotify", "entertainment", /\bspotify\b/],
  ["AMC", "entertainment", /^amc$|\bamc\s*(?:\(|\b(?:deger|northridge|theat(?:er|re)s?|cinemas?|tickets?)\b)/],
  ["CVS", "health", /\bcvs\b/],
  ["Walgreens", "health", /\bwalgreens\b/]
];

const categoryWords = [
  ["groceries", /^(?:fruits?|bananas?)$|\b(?:grocer(?:y|ies)|supermarket|produce|vegetables?|milk|eggs|bread|ingredients)\b/],
  ["food", /^doll[ae]r\s+drinks?$|\b(?:restaurants?|dining|breakfast|brunch|lunch|dinner|takeout|pizza|coffee|cafe|cafeteria|dh?osas?|butterbeer)\b/],
  ["rent", /\b(?:rent(?![\s-]+(?:a[\s-]+)?car)|apartment lease|renter'?s'? insurance)\b/],
  ["utilities", /\b(?:electricity|water bill|gas bill|internet|wifi|wi-fi|utilities|utility bill|phone bill|broadband)\b/],
  ["transport", /\b(?:parking|taxi|gasoline|gas station|bus|metro|subway|transit|tolls?|train tickets?|car rental|rent a car)\b/],
  ["travel", /\b(?:flights?|airfare|hotel|lodging|vacation|airline|trip)\b/],
  ["shopping", /\b(?:shopping|clothing|electronics|furniture|office supplies)\b/],
  ["entertainment", /\b(?:cinema|movies?|concerts?|streaming|bowling|theat(?:er|re))\b/],
  ["health", /\b(?:pharmacy|prescription|medicines?|medical|doctor|dentist|first aid)\b/],
  ["gifts", /\b(?:gifts?|presents?)\b/]
];

const namedMonth = "(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\\.?";
const namedDay = "(?:0?[1-9]|[12]\\d|3[01])(?:st|nd|rd|th)?";
const dateStamp = "(?:" + namedMonth + "\\s+(?:" + namedDay + "(?:,?\\s+\\d{4})?|\\d{4})|" +
  namedDay + "\\s+" + namedMonth + "(?:\\s+\\d{4})?|\\d{4}[-/]\\d{1,2}[-/]\\d{1,2}|\\d{1,2}[-/]\\d{1,2}[-/]\\d{4})";
const datePrefix = new RegExp("^[\\[(]?" + dateStamp + "(?:[\\])]|\\s|[–—:|])+\\s*(?:-\\s*)?", "i");
const dateSuffix = new RegExp("(?:\\s+[–—:-]?\\s*|\\s*[\\[(|]\\s*)" + dateStamp + "\\s*[\\])]?$", "i");
const billingPeriod = new RegExp("^(?:" + namedMonth + "\\s+)?(rent|electricity|utilities|water bill|gas bill|internet|wifi)" +
  "(?:(?:\\s*[-–—:(\\[]\\s*|\\s+)" + namedMonth + "[\\])]?)?$", "i");

function expenseIdentity(description) {
  const original = description.normalize("NFKC").trim().replace(/\s+/g, " ");
  const dated = original.replace(datePrefix, "").replace(dateSuffix, "").trim() || original;
  const label = dated.match(billingPeriod)?.[1] || dated;
  const key = label.toLowerCase().replace(/[’‘]/g, "'");
  // Correct known spellings only when matching merchants. Original bill titles stay intact.
  const merchantKey = key.replace(/\b(?:amezon|amzon)\b/g, "amazon").replace(/\bamazon prim\b/g, "amazon prime");
  const merchants = merchantNames.filter(([, , pattern]) => pattern.test(merchantKey));
  if (merchants.length === 1) {
    const [merchant, category] = merchants[0];
    if (category === "shopping") {
      const purposes = categoryWords.filter(([c, pattern]) => c !== "shopping" && pattern.test(key));
      if (purposes.length === 1) return {label: merchant, key: merchant.toLowerCase(), category: purposes[0][0]};
    }
    return {label: merchant, key: merchant.toLowerCase(), category};
  }
  // A delivery service and a grocer can appear on the same grocery receipt.
  if (merchants.length === 2 && merchants.some(([name]) => name === "DoorDash" || name === "Uber Eats") &&
      merchants.some(([, category]) => category === "groceries") && /\b(?:grocer(?:y|ies)|ingredients)\b/.test(key)) {
    return {label, key, category: "groceries"};
  }
  const hints = new Set(merchants.length ? merchants.map(m => m[1]) :
    categoryWords.filter(([, pattern]) => pattern.test(key)).map(([category]) => category));
  return {label, key, category: hints.size === 1 ? [...hints][0] : "general"};
}

function analyticsDate(month, day = 1) {
  const date = new Date(0);
  date.setUTCFullYear(Math.floor(month / 12), month % 12, day);
  return date;
}

function spendingTrend(expenses, first, last) {
  const buckets = [];
  const singleMonth = first === last;
  const months = last - first + 1;
  const years = Math.floor(last / 12) - Math.floor(first / 12) + 1;
  const step = months <= 12 ? 1 : months <= 36 ? 3 : 12 * Math.ceil(years / 12);
  const startMonth = singleMonth ? first : Math.floor(first / step) * step;
  const formatMonth = (m, options) => analyticsDate(m).toLocaleDateString(undefined, {...options, timeZone: "UTC"});
  if (singleMonth) {
    const days = analyticsDate(first + 1, 0).getUTCDate();
    const month = formatMonth(first, {month: "short", year: "numeric"});
    for (let day = 1; day <= days; day += 7) {
      const end = Math.min(day + 6, days);
      const label = day === end ? String(day) : day + "–" + end;
      buckets.push({label, title: month + " · " + label, amount: 0, count: 0});
    }
  } else {
    for (let start = startMonth; start <= last; start += step) {
      let label = formatMonth(start, {month: "short"});
      let title = formatMonth(start, {month: "long", year: "numeric"});
      const year = Math.floor(start / 12);
      if (step === 3) {
        const quarter = "Q" + (Math.floor(start % 12 / 3) + 1);
        label = quarter + " ’" + String(year).slice(-2);
        title = quarter + " " + year;
      } else if (step >= 12) {
        label = String(year);
        title = step === 12 ? label : year + "–" + (year + step / 12 - 1);
      }
      buckets.push({label, title, amount: 0, count: 0});
    }
  }
  for (const e of expenses) {
    const index = singleMonth ? Math.floor((Number(e.spent_on.slice(8)) - 1) / 7)
      : Math.floor((monthIndex(e.spent_on) - startMonth) / step);
    buckets[index].amount += e.amount;
    buckets[index].count++;
  }
  return {buckets, interval: singleMonth ? "By week" : step === 1 ? "By month" : step === 3 ? "By quarter" :
    step === 12 ? "By year" : "By " + (step / 12) + "-year period"};
}

function groupSpending(g, period, today) {
  const month = monthIndex(today);
  let first, last;
  if (period === "year") {
    first = month - month % 12;
    last = first + 11;
  } else if (period === "month" || period === "last") {
    first = last = period === "month" ? month : month - 1;
  }
  // Use this group's visible, explicitly categorized bills as additional
  // evidence. Date filters affect the report, not the identity of a purchase.
  const groupCategories = new Map(Object.entries(g.analytics_name_categories || {}));
  const identities = new Map(), knownCategories = new Map();
  for (const e of g.expenses) {
    if (!identities.has(e.description)) identities.set(e.description, expenseIdentity(e.description));
    if (e.category && e.category !== "general") {
      const {key} = identities.get(e.description);
      if (!knownCategories.has(key)) knownCategories.set(key, new Set());
      knownCategories.get(key).add(e.category);
    }
  }
  const expenses = g.expenses.filter(e => first === undefined ||
    (monthIndex(e.spent_on) >= first && monthIndex(e.spent_on) <= last));
  const items = new Map(), categories = new Map();
  const members = new Map(g.members.map(m => [m.id, {id: m.id, name: m.name, paid: 0, share: 0}]));
  let total = 0, inferred = 0, earliest = Infinity, latest = -Infinity;
  for (const e of expenses) {
    total += e.amount;
    const index = monthIndex(e.spent_on);
    earliest = Math.min(earliest, index);
    latest = Math.max(latest, index);
    const {label, key, category: nameCategory} = identities.get(e.description);
    if (!items.has(key)) items.set(key, {label, amount: 0, bills: []});
    const item = items.get(key);
    item.amount += e.amount;
    let category = e.category || "general";
    if (category === "general") {
      const known = knownCategories.get(key);
      category = groupCategories.get(key) ??
        (nameCategory === "general" && known?.size === 1 ? [...known][0] : nameCategory);
      if (category !== "general") inferred++;
    }
    item.bills.push({expense: e, category, inferred: category !== (e.category || "general")});
    categories.set(category, (categories.get(category) || 0) + e.amount);
    for (const p of e.payers) members.get(p.member_id).paid += p.amount;
    for (const s of e.splits) members.get(s.member_id).share += s.amount;
  }
  return {
    total, inferred, count: expenses.length, share: members.get(g.my_member_id).share,
    trend: expenses.length ? spendingTrend(expenses, first ?? earliest, last ?? latest) : null,
    categories: [...categories].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])),
    items: [...items.values()].sort((a, b) => b.amount - a.amount || a.label.localeCompare(b.label)),
    members: [...members.values()].sort((a, b) => b.paid - a.paid || b.share - a.share || a.name.localeCompare(b.name))
  };
}

function trendCard({buckets: trend, interval}, cash) {
  const peak = Math.max(...trend.map(b => b.amount));
  const labels = trend.map((b, i) => `<span>${trend.length <= 6 || i === 0 || i === trend.length - 1 ||
    (i % Math.ceil(trend.length / 5) === 0 && i < trend.length - 2) ? esc(b.label) : ""}</span>`).join("");
  const bars = trend.map((b, i) => `<button type="button" data-bucket="${i}" aria-pressed="false"
    aria-label="${esc(b.title)}, ${cash(b.amount)}, ${expenseCount(b.count)}">
    <i style="height:${100 * b.amount / peak}%"${b.amount ? ' class="nonzero"' : ""}></i></button>`).join("");
  return `<section class="insight-card trend-card"><div class="trend-heading"><h2>Spending over time</h2><span>${interval}</span></div>
    <div class="trend-graph"><div class="trend-scale" aria-hidden="true">
      <span>${cash(peak)}</span><span>${cash(Math.round(peak / 2))}</span><span>${cash(0)}</span></div>
      <div class="trend-bars" role="group" aria-label="Spending by period">${bars}</div>
      <div class="trend-labels" aria-hidden="true">${labels}</div></div>
    <div class="trend-readout" aria-live="polite"></div></section>`;
}

function categoryCard(data, cash) {
  let running = 0;
  const stops = [], rows = [];
  for (const [category, amount] of data.categories) {
    const color = Object.hasOwn(categoryColors, category) ? categoryColors[category] : categoryColors.general;
    const start = running;
    running += amount;
    stops.push(`${color} ${100 * start / data.total}% ${100 * running / data.total}%`);
    const percent = (amount / data.total).toLocaleString(undefined, {style: "percent", maximumFractionDigits: 1});
    rows.push(`<li><i style="background:${color}"></i><span class="cat-label">${esc(category)}</span>
      <small>${esc(percent)}</small><strong>${cash(amount)}</strong></li>`);
  }
  return `<section class="insight-card category-card"><h2>By category</h2><div class="category-content">
    <div class="category-ring" aria-hidden="true" style="background:conic-gradient(${stops.join(",")})">
    <div><strong>${data.categories.length}</strong><span>${data.categories.length === 1 ? "category" : "categories"}</span></div></div>
    <ul class="category-legend">${rows.join("")}</ul></div>
    ${data.inferred ? `<p class="chart-caption">Categories inferred from names for ${expenseCount(data.inferred)}.</p>` : ""}</section>`;
}

function expenseCount(n) { return n + (n === 1 ? " expense" : " expenses"); }

function rankedItems(items, g, cash) {
  const row = (item, i) => `<details class="rank-item"><summary>
    <span class="rank-position">${i + 1}</span><span class="rank-info"><strong>${esc(item.label)}</strong>
    <span class="rank-meter"><i style="width:${100 * item.amount / items[0].amount}%"></i></span></span>
    <span class="rank-amount"><strong>${cash(item.amount)}</strong><small>${expenseCount(item.bills.length)}</small></span>
    ${icon("next")}</summary><ul>${item.bills.map(({expense, category, inferred}) =>
      `<li><a href="/g/${g.id}?entry=expense-${expense.id}"><span>${esc(expense.description)}
        <small>${esc(prettyDate(expense.spent_on))} · ${esc(category)}${inferred ? " (from name)" : ""}</small></span>
        <b>${cash(expense.amount)}</b></a></li>`).join("")}</ul></details>`;
  return `<section class="insight-card"><h2>Top items</h2><p class="chart-caption">Grouped by merchant or expense name. Open a row to see the original bills.</p>
    ${items.slice(0, 5).map(row).join("")}
    ${items.length > 5 ? `<details class="more-items"><summary>More items (${items.length - 5})</summary>
    ${items.slice(5).map((item, i) => row(item, i + 5)).join("")}</details>` : ""}</section>`;
}

function memberCard(members, g, cash) {
  const max = Math.max(...members.map(m => Math.max(m.paid, m.share)));
  const meter = (value, cls) => `<td>${cash(value)}<span class="member-meter ${cls}" aria-hidden="true">
    <i style="width:${100 * value / max}%"></i></span></td>`;
  return `<section class="insight-card"><h2>By member</h2><p class="chart-caption">Payments and shares of the selected expenses.</p>
    <table class="insight-members"><thead><tr><th>Member</th><th>Paid</th><th>Share</th></tr></thead>
    <tbody>${members.map(m => `<tr><th scope="row">${esc(m.name)}${m.id === g.my_member_id ? " (you)" : ""}</th>
      ${meter(m.paid, "paid")}${meter(m.share, "share")}</tr>`).join("")}</tbody></table></section>`;
}

function renderGroupAnalytics(root, g) {
  const url = new URL(location.href);
  const selected = url.searchParams.get("period");
  const period = spendingPeriods.has(selected) ? selected : "all";
  const data = groupSpending(g, period, todayISO());
  const cash = cents => esc(money(cents, g.symbol));
  const options = [...spendingPeriods].map(([key, label]) =>
    `<option value="${key}"${key === period ? " selected" : ""}>${label}</option>`).join("");
  root.innerHTML = `<div class="analytics-heading"><h2>Spending overview</h2>
    <select aria-label="Spending period" id="spending-period">${options}</select></div>
    <section class="spend-summary" aria-label="Spending summary"><div><span>Total group spending</span><strong>${cash(data.total)}</strong></div>
    <dl><div><dt>Expenses</dt><dd>${data.count}</dd></div>
    <div><dt>Average expense</dt><dd>${data.count ? cash(Math.round(data.total / data.count)) : "—"}</dd></div>
    <div><dt>Your share</dt><dd>${cash(data.share)}</dd></div></dl></section>
    ${data.count ? `<div class="insight-grid">${trendCard(data.trend, cash)}${categoryCard(data, cash)}
      ${rankedItems(data.items, g, cash)}${memberCard(data.members, g, cash)}</div>`
      : `<section class="insight-card insights-empty">${icon("chart")}<h2>No group expenses for this period</h2>
        ${g.expenses.length ? '<button class="text-btn" id="analytics-all">Show all time</button>' : "<p>Group expenses will appear here when someone adds a bill.</p>"}</section>`}
    <p class="analytics-scope">Based on bills in this group’s Activity. Private bills and settle-up payments are excluded.</p>`;
  function changePeriod(next) {
    if (next === "all") url.searchParams.delete("period");
    else url.searchParams.set("period", next);
    history.replaceState({}, "", url);
    renderGroupAnalytics(root, g);
    root.querySelector("#spending-period").focus({preventScroll: true});
  }
  root.querySelector("#spending-period").onchange = event => changePeriod(event.target.value);
  if (!data.count) {
    const reset = root.querySelector("#analytics-all");
    if (reset) reset.onclick = () => changePeriod("all");
    return;
  }
  const buttons = [...root.querySelectorAll("[data-bucket]")];
  function selectBucket(index) {
    const b = data.trend.buckets[index];
    buttons.forEach((el, i) => el.setAttribute("aria-pressed", String(i === index)));
    root.querySelector(".trend-readout").innerHTML = `<span>${esc(b.title)}</span><strong>${cash(b.amount)}</strong><small>${expenseCount(b.count)}</small>`;
  }
  buttons.forEach((button, index) => button.onclick = () => selectBucket(index));
  const peak = Math.max(...data.trend.buckets.map(b => b.amount));
  selectBucket(data.trend.buckets.findIndex(b => b.amount === peak));
}
