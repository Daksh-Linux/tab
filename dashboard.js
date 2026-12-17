function icon(name) {
  const paths = {
    chart: '<path d="M3 20h18M6 16v-4m6 4V4m6 12V8"/>',
    groups: '<path d="m3 8 9-5 9 5-9 5zM3 12l9 5 9-5M3 16l9 5 9-5"/>',
    friends: '<circle cx="9" cy="8" r="3"/><path d="M3 20v-2a6 6 0 0 1 12 0v2m1-15a3 3 0 0 1 0 6m2 3a5 5 0 0 1 3 5"/>',
    activity: '<path d="M5 3h14v18l-3-2-4 2-4-2-3 2zM8.5 8h7m-7 4h5"/>',
    account: '<circle cx="12" cy="8" r="3.5"/><path d="M4.5 21v-2a7.5 7.5 0 0 1 15 0v2"/>',
    add: '<path d="M12 5v14M5 12h14"/>', next: '<path d="m9 6 6 6-6 6"/>',
    back: '<path d="m14 6-6 6 6 6"/>', join: '<path d="M14 4h6v16h-6M3 12h12m-5-5 5 5-5 5"/>',
    home: '<path d="m3 10 9-7 9 7M5 9v11h14V9m-9 11v-7h4v7"/>',
    trip: '<path d="m2 19 7-12 5 8 3-5 5 9zM6 12l3 2 2-2"/><circle cx="16" cy="5" r="2"/>',
    meal: '<path d="M5 3v6a3 3 0 0 0 6 0V3M8 3v18m11-18c-3 1-4 5-4 9h4m0-9v18"/>',
    arrows: '<path d="m4 8 4-4 4 4M8 4v13m4-1 4 4 4-4m-4 4V7"/>',
    down: '<path d="M18 6 6 18m0-9v9h9"/>', up: '<path d="M6 18 18 6m-9 0h9v9"/>',
    settings: '<path d="M4 7h9m4 0h3M4 17h3m4 0h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
    wallet: '<path d="M3 7h17v13H3zM3 7l13-4v4m4 5h-6v4h6"/>',
    tag: '<path d="m3 3 8 1 10 10-7 7L4 11z"/><circle cx="8" cy="8" r="1"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 2"/>'
  };
  return `<svg class="ui-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${paths[name] || paths.tag}</svg>`;
}

const sections = {groups:"Groups", friends:"Friends", activity:"Activity", account:"Account"};
function tabLink(key) { return key === "groups" ? "/" : "/?tab=" + key; }
function selectedTab() {
  const tab = new URLSearchParams(location.search).get("tab");
  return Object.hasOwn(sections, tab) ? tab : "groups";
}

function shell(active) {
  $("app-nav").innerHTML = Object.entries(sections).map(([key, label]) =>
    `<a href="${tabLink(key)}" ${key === active ? 'aria-current="page"' : ""}>${icon(key)}<span>${label}</span></a>`).join("");
  $("profile-name").textContent = state.me;
  $("mobile-profile").textContent = "@" + state.me;
  $("profile-icon").textContent = initials(state.me);
  document.title = sections[active] + " · Tab";
}

function groupArt(name) {
  if (/home|house|apartment|flat|rent/i.test(name)) return ["home","peach"];
  if (/trip|travel|weekend|holiday|camp|vacation/i.test(name)) return ["trip","lilac"];
  if (/food|dinner|meal|lunch|grocer/i.test(name)) return ["meal","gold"];
  return ["groups","mint"];
}

function thumb(name, friend = false) {
  const [symbol, color] = groupArt(name);
  return friend ? `<span class="thumb person" style="--avatar:${colorFor(name)}">${esc(initials(name))}</span>`
    : `<span class="thumb ${color}">${icon(symbol)}</span>`;
}

function balancePanel(summary) {
  const net = summary.owed_to_me - summary.owed_by_me;
  const hasBoth = summary.owed_to_me > 0 && summary.owed_by_me > 0;
  const label = hasBoth ? (net > 0 ? "Net owed to you" : net < 0 ? "Net you owe" : "Net balance")
    : (net > 0 ? "You are owed" : net < 0 ? "You owe" : "All settled up");
  return `<section class="overview" aria-label="Overall balance">
    <div class="banner"><div class="banner-copy"><div class="overline">${icon("wallet")} Overall balance</div>
      <h2>${label}</h2>
      <strong>${esc(money(Math.abs(net), "$"))}</strong></div>
      <div class="bill-art" aria-hidden="true"><i></i><b><em></em><em></em><em></em></b><span>✓</span></div></div>
    <div class="balance-pair"><div>${icon("down")}<span>You are owed<strong class="green">${money(summary.owed_to_me,"$")}</strong></span></div>
    <div>${icon("up")}<span>You owe<strong class="red">${money(summary.owed_by_me,"$")}</strong></span></div></div></section>`;
}

function balanceRows(summary) {
  const rows = summary.people.map(p => `<div class="brow">${thumb(p.name,true)}
    <div class="grow ellipsis"><strong>${esc(p.name)}</strong><small>${esc(p.username ? "@"+p.username : p.group_name)}</small></div>
    <div class="amt ${p.amount > 0 ? "green" : "red"}">${p.amount > 0 ? "owes you" : "you owe"} <b>${money(Math.abs(p.amount),p.symbol)}</b></div></div>`).join("");
  return `<section class="side-card"><h2>Balance breakdown</h2>${rows || '<p class="quiet">You’re all settled up.</p>'}</section>`;
}

function ledgerRow(id, name, subtitle, balance, symbol, friend = false) {
  return `<button class="gitem" data-open-group="${id}">${thumb(name,friend)}
    <span class="grow ellipsis"><strong>${esc(name)}</strong><small>${esc(subtitle)}</small></span>
    <span class="amt ${balance > 0 ? "green" : balance < 0 ? "red" : "dim"}">${balance ?
      `<small>${balance > 0 ? "you are owed" : "you owe"}</small><b>${money(Math.abs(balance),symbol)}</b>` : "Settled up"}</span>${icon("next")}</button>`;
}

function activityRows(items) {
  return items.map(a => `<button class="gitem" data-open-group="${a.group_id}" data-entry="${a.kind}-${a.id}">
    <span class="thumb ${a.kind === "settlement" ? "mint" : "peach"}">${icon(a.kind === "settlement" ? "arrows" : "activity")}</span>
    <span class="grow ellipsis"><strong>${esc(a.title)}</strong><small>${esc(a.ledger)} · ${esc(prettyDate(a.day))}</small></span>
    <b class="amt">${money(a.amount,"$")}</b>${icon("next")}</button>`).join("");
}

function bindLedgerRows() {
  $("view").querySelectorAll("[data-open-group]").forEach(button => {
    button.onclick = () => go("/g/" + button.dataset.openGroup +
      (button.dataset.entry ? "?entry=" + button.dataset.entry : ""));
  });
}

function chooseExpense(groups, friends) {
  const choices = [...groups.filter(g => !g.archived).map(g => ({id:g.id, name:g.name, friend:false})),
    ...friends.map(f => ({id:f.group_id, name:f.username, friend:true}))];
  if (choices.length === 1) return go("/g/" + choices[0].id + "?add=1");
  modal(`<h2>Add expense</h2>${choices.length ? `<p class="quiet">Who is this expense with?</p>
    <div class="glist">${choices.map(c => `<button class="gitem" data-choice="${c.id}">${thumb(c.name,c.friend)}
    <strong class="grow">${esc(c.name)}</strong>${icon("next")}</button>`).join("")}</div>` :
    '<p class="quiet">Create a group or add a friend to start sharing expenses.</p><div class="btnrow"><button class="primary" id="choose-new">Create group</button><button class="ghost" id="choose-friend">Add friend</button></div>'}
    <button class="ghost cancel" id="choose-close">Cancel</button>`, (root, close) => {
      root.querySelectorAll("[data-choice]").forEach(b => b.onclick = () => { close(); go("/g/"+b.dataset.choice+"?add=1"); });
      if ($("choose-new")) $("choose-new").onclick = () => {close(); newGroupModal();};
      if ($("choose-friend")) $("choose-friend").onclick = () => {close(); addFriendModal();};
      $("choose-close").onclick = close;
    });
}

async function showDashboard() {
  const ticket = ++viewVersion;
  const tab = selectedTab();
  state.group = null;
  shell(tab);
  $("bar").innerHTML = `<h1>${sections[tab]}</h1><div id="page-actions"></div>`;
  $("view").innerHTML = '<p class="quiet">Loading…</p>';
  if (tab === "account") {
    $("view").innerHTML = `<div class="account-panel"><section class="side-card"><div class="profile-head">${thumb(state.me,true)}
      <h2>${esc(state.me)}</h2></div><button class="account-row" id="btn-theme">Switch to ${currentTheme()==="dark" ? "light" : "dark"} mode</button>
      <button class="account-row" id="btn-push" hidden>Enable notifications</button>
      <a class="account-row" href="/legal">Terms &amp; privacy</a><a class="account-row" href="/legal#contact">Contact</a>
      <button class="account-row" id="btn-logout">Log out</button></section>
      <details class="side-card"><summary>Account settings</summary><button class="account-row red" id="btn-delete-account">
      ${state.shared ? "Delete Tab data" : "Delete account"}</button></details></div>`;
    $("btn-theme").onclick = () => {applyTheme(currentTheme()==="dark" ? "light" : "dark"); showDashboard();};
    $("btn-logout").onclick = async () => {await api("POST","/logout"); location.href="/login";};
    $("btn-delete-account").onclick = deleteAccountModal;
    wirePushButton();
    return;
  }
  try {
    const [summary, groups, friends, activity] = await Promise.all([
      api("GET","/summary"), api("GET","/groups"), api("GET","/friends"),
      tab === "friends" ? Promise.resolve({items:[]}) : api("GET","/activity")]);
    if (ticket !== viewVersion || !summary || !groups || !friends || !activity) return;
    $("page-actions").innerHTML = `<button class="add-expense" id="home-add">${icon("add")} Add expense</button>`;
    const privateTabs = friends.private_tabs || [];
    $("home-add").onclick = () => chooseExpense(groups.groups, [...friends.friends, ...privateTabs]);
    const active = groups.groups.filter(g => !g.archived), archived = groups.groups.filter(g => g.archived);
    const renderGroup = g => ledgerRow(g.id,g.name,g.member_count+" members",g.my_balance,g.symbol);
    const recent = activityRows(activity.items.slice(0,3));
    let content;
    if (tab === "groups") {
      content = `<section><div class="section-head"><h2>Your groups</h2><button class="text-btn" id="new-group">${icon("add")} Create group</button></div>
        <div class="glist">${active.map(renderGroup).join("") || '<p class="empty">Create your first group to start splitting expenses.</p>'}</div>
        ${archived.length ? `<details class="archive"><summary>Archived groups (${archived.length})</summary><div class="glist">${archived.map(renderGroup).join("")}</div></details>` : ""}
        <button class="text-btn join-link" id="btn-join">${icon("join")} Join with a code</button></section>
        ${recent ? `<section><div class="section-head"><h2>Recent activity</h2><a href="/?tab=activity">View all</a></div><div class="glist">${recent}</div></section>` : ""}`;
    } else if (tab === "friends") {
      const requests = friends.incoming.map(r => `<div class="brow">${thumb(r.username,true)}<span class="grow">${esc(r.username)}</span>
        <button class="ghost" data-respond="${esc(r.username)}" data-accept="1">Accept</button><button class="iconbtn" data-respond="${esc(r.username)}">Decline</button></div>`).join("");
      content = `${requests ? `<section><h2>Friend requests</h2><div class="card">${requests}</div></section>` : ""}
        <section><div class="section-head"><h2>Your friends</h2><button class="text-btn" id="btn-addfriend">${icon("add")} Add friend</button></div>
        <div class="glist">${friends.friends.map(f=>ledgerRow(f.group_id,f.username,"Personal tab",f.balance,f.symbol,true)).join("") ||
        '<p class="empty">Add a friend by username to split one-to-one expenses.</p>'}</div>
        ${friends.outgoing.length ? `<p class="quiet">Pending requests: ${friends.outgoing.map(r=>esc(r.username)).join(", ")}</p>` : ""}</section>
        ${privateTabs.length ? `<section><div class="section-head"><h2>Private tabs</h2></div><div class="glist">${privateTabs.map(f=>ledgerRow(f.group_id,f.username,"Shared expenses",f.balance,f.symbol,true)).join("")}</div></section>` : ""}`;
    } else {
      content = `<section><div class="section-head"><h2>Recent transactions</h2></div><div class="glist">${activityRows(activity.items) ||
        '<p class="empty">Your expenses and payments will appear here.</p>'}</div></section>`;
    }
    $("view").innerHTML = `<div class="dashboard-grid"><div class="main-col">${tab !== "activity" ? balancePanel(summary) : ""}${content}</div>
       <aside>${balanceRows(summary)}</aside></div>`;
    bindLedgerRows();
    if ($("new-group")) $("new-group").onclick = newGroupModal;
    if ($("btn-join")) $("btn-join").onclick = () => joinFlow("");
    if ($("btn-addfriend")) $("btn-addfriend").onclick = addFriendModal;
    $("view").querySelectorAll("[data-respond]").forEach(b => b.onclick = async () => {
      try { await api("POST","/friends/respond",{username:b.dataset.respond,accept:!!b.dataset.accept}); showDashboard(); }
      catch (err) {toast(err.message,true);}
    });
  } catch (err) {
    if (ticket === viewVersion) $("view").innerHTML = `<p class="empty">${esc(err.message)}</p>`;
  }
}
