"""Expense-editor regressions. Install Playwright and its Chromium browser, then
run python test_browser.py. TAB_BROWSER_CHANNEL can select installed msedge or chrome.
"""
import os
import json
import sqlite3
from contextlib import closing
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.request

from playwright.sync_api import sync_playwright
from test_tab import free_port


def check_editor(page, base):
    api = page.context.request

    def post(path, **data):
        response = api.post(base + "/api/" + path, data=data)
        assert response.ok, response.text()
        return response.json()

    def get(path):
        response = api.get(base + "/api/" + path)
        assert response.ok, response.text()
        return response.json()

    def save_edit():
        with page.expect_response(lambda r: r.request.method == "PATCH") as result:
            page.locator("#x-save").click()
        assert result.value.ok, result.value.text()

    post("signup", username="editorcheck", password="test-fixture-only")
    gid = post("groups", name="Dinner", members=["Alex", "Sam"])["id"]
    group = f"groups/{gid}"
    ids = [m["id"] for m in get(group)["members"]]
    inputs = [{"member_id": mid, "value": weight} for mid, weight in zip(ids, [2, 1, 1])]
    eid = post(group + "/expenses", description="Dinner", amount=120, participants=inputs,
               split_type="shares", paid_by=ids[0])["id"]

    def open_edit(expense_id):
        page.goto(f"{base}/g/{gid}")
        page.locator(f'[data-expense="{expense_id}"]').click()

    def read(expense_id):
        return next(e for e in get(group)["expenses"] if e["id"] == expense_id)

    before = read(eid)
    balances = get(group)["balances"]
    open_edit(eid)
    assert [page.locator(f'[data-val="{mid}"]').input_value() for mid in ids] == ["2", "1", "1"]
    page.locator("#x-desc").fill("Dinner receipt")
    save_edit()
    assert read(eid) == dict(before, description="Dinner receipt")
    assert get(group)["balances"] == balances
    print("Passed: renaming a weighted expense keeps each member's share and balance")

    eid = post(group + "/expenses", description="Groceries", amount=120, participants=inputs,
               payers=[{"member_id": ids[0], "amount": 80}, {"member_id": ids[1], "amount": 40}])["id"]
    before = read(eid)
    balances = get(group)["balances"]
    open_edit(eid)
    page.locator("#x-desc").fill("Groceries receipt")
    save_edit()
    assert read(eid) == dict(before, description="Groceries receipt")
    assert get(group)["balances"] == balances
    open_edit(eid)
    page.locator(f'[data-payer="{ids[0]}"]').fill("75")
    page.locator(f'[data-payer="{ids[1]}"]').fill("45")
    save_edit()
    assert {p["member_id"]: p["amount"] for p in read(eid)["payers"]} == {ids[0]: 7500, ids[1]: 4500}
    assert read(eid)["splits"] == before["splits"]
    print("Passed: both payer credits survive a rename and can be edited explicitly")

    for title, owner_paid in [("Work trip", True), ("Weekend trip", False)]:
        other_gid = post("groups", name=title, members=["Casey"])["id"]
        other = f"groups/{other_gid}"
        me, guest = [m["id"] for m in get(other)["members"]]
        post(other + "/expenses", description="Lunch", amount=20, paid_by=me if owner_paid else guest,
             participants=[{"member_id": me}, {"member_id": guest}])
    page.goto(base)
    for title, direction in [("Work trip", "owes you"), ("Weekend trip", "you owe")]:
        row = page.locator(".brow").filter(has_text="Casey").filter(has_text=title)
        assert direction + " $10.00" in " ".join(row.inner_text().split())
    print("Passed: two guests named Casey have separate labeled dashboard balances")

    page.goto(f"{base}/g/{gid}")
    page.locator("#fab").click()
    page.locator("#x-desc").fill("Three-way rounding")
    page.locator("#x-amt").fill("10")
    page.locator('[data-t="shares"]').click()
    preview = page.locator("#x-remain")
    assert preview.inner_text() == "editorcheck $3.34 · Alex $3.33 · Sam $3.33"
    with page.expect_response(lambda r: r.request.method == "POST" and r.url.endswith("/expenses")) as result:
        page.locator("#x-save").click()
    assert result.value.ok, result.value.text()
    saved = read(result.value.json()["id"])
    assert {s["member_id"]: s["amount"] for s in saved["splits"]} == dict(zip(ids, [334, 333, 333]))
    print("Passed: the three-way $10 shares preview matches the cents actually saved")

    reversed_inputs = [{"member_id": mid, "value": 0.125} for mid in reversed(ids)]
    eid = post(group + "/expenses", description="Original participant order", amount=10,
               split_type="shares", participants=reversed_inputs, paid_by=ids[0])["id"]
    open_edit(eid)
    assert preview.inner_text() == "editorcheck $3.33 · Alex $3.33 · Sam $3.34"
    page.locator("#x-amt").fill("0.02")
    assert preview.inner_text() == "editorcheck $0.00 · Alex $0.01 · Sam $0.01"
    save_edit()
    assert {s["member_id"]: s["amount"] for s in read(eid)["splits"]} == {ids[1]: 1, ids[2]: 1}
    print("Passed: fractional weights and amount-only edits preserve the original tie order")


def check_calculator(page, base):
    api = page.context.request
    response = api.post(base + "/api/groups", data={"name": "Calculator fixture"})
    assert response.ok, response.text()
    gid = response.json()["id"]
    group = f"{base}/api/groups/{gid}"
    page.goto(f"{base}/g/{gid}")
    page.locator("#fab").click()
    page.locator("#x-desc").fill("Calculator dummy bill")
    toggle = page.locator("#x-calcbtn")
    amount = page.locator("#x-amt")
    output = page.locator("#x-calc-out")
    toggle.click()

    def press(keys):
        page.evaluate("""keys => {
            for (const k of keys) document.querySelector('[data-k="' + k + '"]').click();
        }""", list(keys))

    for keys, expected in [
        ("2.01/2=", "1.01"), ("2.03/2=", "1.02"), ("0-2.03=/2=", "-1.02"),
        ("1/8=", "0.13"), ("1/6=", "0.17"), ("1/3=", "0.33"), ("1/1000=", "0"),
        ("1.005=", "1.01"), ("2.675*1=", "2.68"), ("0.1+0.2=", "0.3"),
        ("0.015-0.01=", "0.01"), ("1.0049=", "1"), ("10/3*3=", "9.99"),
        ("0.003/0.002=", "1.5"), ("20+*2=", "40"),
    ]:
        press(["clear", *keys])
        assert output.inner_text() == expected, (keys, expected, output.inner_text())
    print("Passed: calculator arithmetic, fractional divisors, half cents and chained operations")

    press(["clear", *"8/0="])
    assert "divide by zero" in page.locator("#toast").inner_text()
    assert amount.input_value() == "8"
    page.locator("#x-save").click()
    assert output.is_visible() and not api.get(group).json()["expenses"]
    press("2=")
    assert amount.input_value() == "4"
    press(["clear", *"999999999999*2="])
    assert "too big" in page.locator("#toast").inner_text()
    assert amount.input_value() == "999999999999"
    print("Passed: invalid division cannot save and the divisor can be corrected")

    amount.fill("1.005")
    press("*3=")
    assert amount.input_value() == "3.02"
    press(["clear", *"8/2"])
    toggle.click()
    assert amount.input_value() == "4"
    toggle.click()
    press(["clear", *"10/4"])
    with page.expect_response(lambda r: r.request.method == "POST" and r.url.endswith("/expenses")) as saved:
        page.locator("#x-save").click()
    assert saved.value.ok, saved.value.text()
    assert [e["amount"] for e in api.get(group).json()["expenses"]] == [250]
    print("Passed: hiding or saving finishes the calculation and a dummy $10 / 4 bill saves as $2.50")


def check_navigation(page, base):
    page.goto(base)
    for width in (320, 390, 1280):
        page.set_viewport_size({"width": width, "height": 844})
        nav = page.get_by_role("navigation", name="Main navigation")
        for title in ("Groups", "Friends", "Activity", "Account"):
            nav.get_by_role("link", name=title).click()
            page.get_by_role("heading", name=title, exact=True, level=1).wait_for()
            assert nav.locator('[aria-current="page"]').inner_text() == title
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.get_by_role("button", name="Switch to dark mode").click()
    page.reload()
    page.get_by_role("button", name="Switch to light mode").wait_for()
    assert page.locator("html").get_attribute("data-theme") == "dark"
    page.get_by_role("button", name="Switch to light mode").click()
    nav.get_by_role("link", name="Activity").click()
    page.get_by_role("button", name="Calculator dummy bill", exact=False).click()
    assert page.locator("#x-desc").input_value() == "Calculator dummy bill"
    page.goto(base)
    page.get_by_role("button", name="Add expense", exact=True).click()
    page.get_by_role("button", name="Work trip", exact=True).click()
    assert page.locator("#x-desc").input_value() == ""
    assert page.get_by_role("dialog", name="Add expense").is_visible()
    assert page.title() == "Work trip · Tab"
    label = page.evaluate("balancePanel({owed_to_me:1000,owed_by_me:1000})")
    assert "Net balance" in label and "All settled up" not in label
    print("Passed: mobile and desktop navigation, dark mode, activity details and expense chooser")


def check_private_routing(page, base):
    api = page.context.request
    gid = api.post(base + "/api/groups", data={"name": "Guest routing", "members": ["Pat", "Dana"]}).json()["id"]
    path = f"/g/{gid}"
    detail = api.get(f"{base}/api/groups/{gid}").json()
    me, pat, dana = [m["id"] for m in detail["members"]]

    def fill_bill(name):
        page.goto(base + path)
        page.locator("#fab").click()
        page.locator("#x-desc").fill(name)
        page.locator("#x-amt").fill("12")
        page.locator(f'[data-on="{dana}"]').uncheck()

    fill_bill("Guest lunch")
    assert "Everyone in the group" in page.locator("#x-route").inner_text()
    page.locator("#x-save").click()
    page.locator(".exp").filter(has_text="Guest lunch").wait_for()
    context = page.context.browser.new_context()
    try:
        guest = context.new_page()
        assert context.request.post(base + "/api/signup", data={"username": "routepat", "password": "fixture-password"}).ok
        guest.goto(base + "/join/" + detail["invite_code"])
        guest.locator("#j-claim").select_option(str(pat))
        guest.locator("#j-go").click()
        guest.wait_for_url(base + path)
        guest.goto(base + "/?tab=friends")
        guest.get_by_role("button", name="editorcheck Personal tab", exact=False).click()
        guest.locator(".exp").filter(has_text="Guest lunch").wait_for()
        pair_url = guest.url
        fill_bill("Private coffee")
        assert "Only the two people" in page.locator("#x-route").inner_text()
        page.locator("#x-paid").select_option(str(dana))
        assert page.locator("#x-route").is_hidden()
        page.locator("#x-paid").select_option(str(me))
        page.locator("#x-save").click()
        page.wait_for_url(pair_url)
        page.locator(".exp").filter(has_text="Private coffee").wait_for()
        assert not api.get(f"{base}/api/groups/{gid}").json()["expenses"]
    finally:
        context.close()
    print("Passed: guest notice, claim, automatic friendship, private save and correct destination")


def check_history(page, base, database):
    api = page.context.request
    gid = api.post(base + "/api/groups", data={"name": "House history"}).json()["id"]
    path = f"{base}/api/groups/{gid}"
    assert api.post(path + "/members", data={"username": "routepat"}).ok
    group = api.get(path).json()
    a, b = [m["id"] for m in group["members"]]
    eid = api.post(path + "/expenses", data={"description": "Shared cab", "amount": 10.01,
                   "paid_by": a, "participants": [{"member_id": b}, {"member_id": a}]}).json()["id"]
    pid = next(f["group_id"] for f in api.get(base + "/api/friends").json()["friends"] if f["username"] == "routepat")
    pair = api.get(f"{base}/api/groups/{pid}").json()
    target = {m["username"]: m["id"] for m in pair["members"]}
    with closing(sqlite3.connect(database)) as fixture, fixture:
        mapping = {m["id"]: target[m["username"]] for m in group["members"]}
        fixture.execute("INSERT INTO private_expense_history VALUES (?,?,?)", (eid, pid, json.dumps(mapping)))
    page.goto(f"{base}/g/{gid}")
    page.get_by_text("These balances include older bills shown in private tabs.").wait_for()
    assert page.get_by_text("Shared cab").count() == 0
    page.goto(f"{base}/g/{pid}")
    entry = page.locator(f'[data-expense="{eid}"]')
    assert "Settles through House history" in entry.inner_text()
    entry.click()
    assert page.get_by_text("This expense settles through House history.").is_visible()
    assert page.locator("#x-amt").input_value() == "10.01"
    print("Passed: historical private bill and editor both identify the group that settles it")
    third = api.post(path + "/members", data={"name":"Morgan"}).json()["id"]
    eid = api.post(path + "/expenses", data={"description":"Amazon fixture","amount":99.23,
                   "paid_by":b, "participants":[{"member_id":m} for m in (a,b,third)]}).json()["id"]
    page.goto(f"{base}/g/{gid}")
    page.locator(f'[data-expense="{eid}"]').click()
    page.locator(f'[data-on="{b}"]').uncheck()
    page.locator(f'[data-on="{third}"]').uncheck()
    assert "Only the two people" in page.locator("#x-route").inner_text()
    page.locator("#x-save").click()
    page.wait_for_url(f"{base}/g/{pid}")
    page.locator(f'[data-expense="{eid}"]').wait_for()
    assert api.get(path).json()["expenses"] == []
    bill = next(e for e in api.get(f"{base}/api/groups/{pid}").json()["expenses"] if e["id"] == eid)
    assert bill["payers"] == [{"member_id":target["routepat"], "amount":9923}]
    assert bill["splits"] == [{"member_id":target["editorcheck"], "amount":9923}]
    print("Passed: editing a three-person bill to one payer and one debtor files $99.23 in their private tab")
    page.goto(f"{base}/g/{gid}?view=analytics")
    page.get_by_text("No group expenses for this period").wait_for()
    assert page.locator(".spend-summary>div>strong").inner_text() == "$0.00"
    assert "Shared cab" not in page.locator("#group-analytics").inner_text()
    page.goto(f"{base}/g/{pid}?view=analytics")
    page.locator("#fab").wait_for()
    assert page.locator("#group-analytics, .group-views").count() == 0


def check_group_analytics(page, base):
    from datetime import datetime, timezone

    page.clock.set_fixed_time(datetime(2026, 12, 10, 12, tzinfo=timezone.utc))
    api = page.context.request
    response = api.post(base + "/api/groups", data={"name":"Maple Street apartment", "members":["Avery", "Jamie"]})
    assert response.ok
    gid = response.json()["id"]
    path = f"{base}/api/groups/{gid}"
    a, b, c = [m["id"] for m in api.get(path).json()["members"]]
    participants = [{"member_id": i} for i in (a, b, c)]
    for title, amount, category, day, payer in [
        ("Vons Nov 2", 60, "general", "2026-11-02", a),
        ("VONS (20 Nov)", 30, "general", "2026-11-20", b),
        ("Train tickets", 120, "travel", "2026-09-05", None),
        ("Dinner", 45.01, "general", "2026-12-03", c),
        ("Fruit", 15, "groceries", "2026-12-04", a),
        ("Electricity", 75.02, "general", "2026-02-07", b),
        ("First aid", 11.99, "general", "2025-12-11", b),
    ]:
        payment = {"paid_by": payer} if payer else {"payers":[{"member_id":a,"amount":40},{"member_id":c,"amount":80}]}
        result = api.post(path + "/expenses", data=dict(description=title, amount=amount, category=category,
                         spent_on=day, participants=participants, **payment))
        assert result.ok, result.text()
    assert api.post(path + "/settlements", data={"from_member":b, "to_member":a, "amount":9.99}).ok
    before = api.get(path).json()
    page.goto(f"{base}/g/{gid}")
    page.get_by_role("link", name="Analytics", exact=True).click()
    total = page.locator(".spend-summary>div>strong")
    assert total.inner_text() == "$357.02"
    assert page.locator(".spend-summary dd").all_text_contents() == ["7", "$51.00", "$119.02"]
    assert "By quarter" in page.locator(".trend-heading").inner_text()
    assert "Q4 2026" in page.locator(".trend-readout").inner_text() and "$150.01" in page.locator(".trend-readout").inner_text()
    assert page.locator(".category-legend li").filter(has_text="groceries").locator("strong").inner_text() == "$105.00"
    assert page.get_by_text("Categories inferred from names for 5 expenses.").is_visible()
    assert page.locator(".category-legend li").filter(has_text="travel").locator("strong").inner_text() == "$120.00"
    ranks = page.locator(".rank-item>summary")
    assert "Train tickets" in ranks.nth(0).inner_text() and "$120.00" in ranks.nth(0).inner_text()
    assert ranks.nth(1).locator(".rank-info strong").inner_text() == "Vons"
    assert "$90.00" in ranks.nth(1).inner_text() and "2 expenses" in ranks.nth(1).inner_text()
    ranks.nth(1).click()
    purchases = page.locator(".rank-item[open] li a")
    assert purchases.count() == 2
    assert "VONS (20 Nov)" in purchases.first.inner_text() and "Vons Nov 2" in purchases.last.inner_text()
    assert "groceries (from name)" in purchases.first.inner_text()
    purchases.first.click()
    assert page.locator("#x-amt").input_value() == "30.00"
    page.go_back()
    assert total.inner_text() == "$357.02"
    member_rows = page.locator(".insight-members tbody tr")
    assert [s.strip() for s in member_rows.filter(has_text="Jamie").locator("td").all_text_contents()] == ["$125.01", "$118.99"]
    select = page.get_by_label("Spending period")
    for period, expected in [("year","$345.03"), ("last","$90.00"), ("month","$60.01")]:
        select.select_option(period)
        assert total.inner_text() == expected
    assert page.locator(".spend-summary dd").all_text_contents() == ["2", "$30.01", "$20.01"]
    bars = page.locator("[data-bucket]")
    assert bars.count() == 5 and "$60.01" in bars.first.get_attribute("aria-label")
    bars.nth(1).click()
    assert "$0.00" in page.locator(".trend-readout").inner_text()
    page.reload()
    assert total.inner_text() == "$60.01" and select.input_value() == "month"
    page.clock.set_fixed_time(datetime(2027, 1, 10, 12, tzinfo=timezone.utc))
    page.reload()
    page.get_by_text("No group expenses for this period").wait_for()
    select.select_option("last")
    assert total.inner_text() == "$60.01"
    select.select_option("month")
    page.get_by_role("button", name="Show all time").click()
    assert total.inner_text() == "$357.02"
    for width in (320, 390, 1360):
        page.set_viewport_size({"width":width, "height":860})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.evaluate("applyTheme('dark')")
    page.reload()
    assert page.locator("html").get_attribute("data-theme") == "dark" and total.inner_text() == "$357.02"
    page.evaluate("applyTheme('light')")
    assert before == api.get(path).json()
    assert page.locator(".category-ring").is_visible() and page.locator(".trend-bars").is_visible()
    print("Passed: spending totals, dates, average rounding, item drilldown, chart buckets and multi-payer shares")
    examples = [
        ("Smart and Final (6 Dec)", "Smart & Final", "groceries"),
        ("Super King Nov 13, 2026", "Super King", "groceries"),
        ("RTC Las Vegas", "RTC Las Vegas", "transport"),
        ("Trader Joe’s Nov 13", "Trader Joe’s", "groceries"),
        ("Uber Eats dinner", "Uber Eats", "food"), ("Uber ride", "Uber", "transport"),
        ("Amazon gift card", "Amazon", "gifts"), ("Amazon Fresh", "Amazon Fresh", "groceries"),
        ("Amazon Prime Video", "Prime Video", "entertainment"),
        ("Costco gas", "Costco Gas", "transport"), ("Costco", "Costco", "shopping"),
        ("Studio 54 (11 Dec)", "Studio 54", "general"), ("Project 12", "Project 12", "general"),
        ("2026-12-02 - Lantern Co", "Lantern Co", "general"),
        ("Rent (December)", "Rent", "rent"), ("November Rent", "Rent", "rent"),
        ("RentMay", "RentMay", "general"),
        ("Maggie May", "Maggie May", "general"),
        ("Vons and Ralphs", "Vons and Ralphs", "groceries"),
        ("Vons & Netflix", "Vons & Netflix", "general"),
        ("brunch and parking", "brunch and parking", "general"), ("electricity", "electricity", "utilities"),
        ("Amezon", "Amazon", "shopping"), ("amzon groceries", "Amazon", "groceries"),
        ("amezon prim", "Amazon Prime", "shopping"), ("Amezon prime Sep10", "Amazon Prime", "shopping"),
        ("Amezon Prim Video", "Prime Video", "entertainment"), ("Amezon fresh", "Amazon Fresh", "groceries"),
        ("Doller tree", "Dollar Tree", "shopping"), ("Dolar-Tree", "Dollar Tree", "shopping"),
        ("Dollar tree", "Dollar Tree", "shopping"), ("Smart n final", "Smart & Final", "groceries"),
        ("IN & Out", "In-N-Out", "food"), ("In & out", "In-N-Out", "food"),
        ("In-N-Out Burger", "In-N-Out", "food"), ("Dominos", "Domino’s", "food"),
        ("Taco bell", "Taco Bell", "food"), ("Salsa and beer", "Salsa & Beer", "food"),
        ("Himalian Momos", "Himalayan Momos", "food"), ("DILHI SPICY LAND", "Delhi Spicy Land", "food"),
        ("Woodland dhosa", "Woodland dhosa", "food"), ("doller Drink", "doller Drink", "food"),
        ("Butterbeer - Universal studios - 2 Nov 2026", "Butterbeer - Universal studios", "food"),
        ("ARCO gas vegas", "ARCO", "transport"), ("LADWP", "LADWP", "utilities"),
        ("AMC Deger", "AMC", "entertainment"), ("Example movie - AMC Northridge", "AMC", "entertainment"),
        ("Amc (matinee)", "AMC", "entertainment"), ("Fruit", "Fruit", "groceries"),
        ("Banana", "Banana", "groceries"), ("RT kitchen (khaman)", "RT Kitchen", "food"),
        ("Conservice (2/1/26-2/28/26)", "Conservice", "utilities"),
        ("Annual Renters insurance", "Annual Renters insurance", "rent"),
        ("Doordash vons - burger ingredients", "Doordash vons - burger ingredients", "groceries"),
        ("Doordash and Vons", "Doordash and Vons", "general"), ("rent + utilities", "rent + utilities", "general"),
        ("Chasecheck", "Chasecheck", "general"), ("WOODLAND", "WOODLAND", "general"),
        ("Indian", "Indian", "general"), ("Vally market place ( July 16)", "Vally market place", "general"),
        ("AMC stock", "AMC stock", "general"), ("Amezonian", "Amezonian", "general"),
        ("Doller treehouse", "Doller treehouse", "general"), ("checking in & out", "checking in & out", "general"),
    ]
    recognized = page.evaluate("names => names.map(expenseIdentity)", [title for title, _, _ in examples])
    for actual, (title, label, category) in zip(recognized, examples):
        assert (actual["label"], actual["category"]) == (label, category), (title, actual)
    def learned_categories(saved):
        return page.evaluate("""saved => {
            const bill = (description, category, spent_on) =>
              ({description, category, spent_on, amount:100, payers:[], splits:[]});
            const expenses = [bill('Lantern Co (2026-12-03)', 'general', '2026-12-03'),
              ...saved.map(c => bill('Lantern Co (Nov 1)', c, '2026-11-01'))];
            return groupSpending({members:[{id:1,name:'Test'}], my_member_id:1, expenses},
                                 'month','2026-12-10').categories;
        }""", saved)
    assert learned_categories(["utilities"]) == [["utilities", 100]]
    assert learned_categories(["utilities", "travel"]) == [["general", 100]]
    print("Passed: expense-name recognition, dated purchases, explicit categories, and ambiguous or unknown names")


def check_spelling_in_analytics(page, base):
    api = page.context.request
    created = api.post(base + "/api/groups", data={"name": "Spelling test", "members": ["Casey", "Morgan"]})
    assert created.ok
    gid = created.json()["id"]
    path = f"{base}/api/groups/{gid}"
    people = [{"member_id": m["id"]} for m in api.get(path).json()["members"]]
    for name, amount, category in [
        ("Amezon", 12.34, "general"), ("Amazon", 3.66, "general"),
        ("Doller tree", 4.25, "general"), ("Dollar Tree", 5.75, "general"),
        ("WOODLAND", 2.50, "general"), ("Indian", 1.50, "general"), ("Doller tree", 7, "gifts"),
    ]:
        response = api.post(path + "/expenses", data=dict(description=name, amount=amount, category=category,
                            spent_on="2026-05-05", paid_by=people[0]["member_id"], participants=people))
        assert response.ok, response.text()
    before = api.get(path).json()
    page.goto(f"{base}/g/{gid}?view=analytics")
    assert page.locator(".spend-summary>div>strong").inner_text() == "$37.00"
    assert {row.locator(".cat-label").inner_text().lower(): row.locator("strong").inner_text()
            for row in page.locator(".category-legend li").all()} == {
                "shopping": "$26.00", "gifts": "$7.00", "general": "$4.00"}
    for merchant, amount, count in [("Dollar Tree", "$17.00", 3), ("Amazon", "$16.00", 2)]:
        item = page.locator(".rank-item").filter(has=page.locator("summary").get_by_text(merchant, exact=True))
        summary = item.locator("summary")
        assert summary.locator(".rank-amount strong").inner_text() == amount
        summary.click()
        assert item.locator("li a").count() == count
    assert page.locator(".rank-item[open] li a").filter(has_text="Amezon").count() == 1
    assert page.locator(".rank-item[open] li a").filter(has_text="Doller tree").count() == 2
    assert before == api.get(path).json()
    print("Passed: misspellings combine under the same merchant, unclear bills stay General and the dummy ledger is unchanged")


def check_group_name_categories(page, base, database):
    api = page.context.request

    def make_group(bills):
        group = api.post(base + "/api/groups", data={"name": "Category fixture", "members": ["Alex", "Kai"]})
        assert group.ok
        gid = group.json()["id"]
        path = f"{base}/api/groups/{gid}"
        people = [{"member_id": m["id"]} for m in api.get(path).json()["members"]]
        for title, amount, category in bills:
            result = api.post(path + "/expenses", data=dict(description=title, amount=amount, category=category,
                              spent_on="2026-04-12", paid_by=people[0]["member_id"], participants=people))
            assert result.ok, result.text()
        return gid, path

    def category_totals(gid):
        page.goto(f"{base}/g/{gid}?view=analytics")
        page.locator(".category-legend li").first.wait_for()
        return {row.locator(".cat-label").inner_text().lower(): row.locator("strong").inner_text()
                for row in page.locator(".category-legend li").all()}

    gid, path = make_group([
        ("WOODLAND", 8.60, "general"), ("Indian", 3.40, "general"),
        ("Vally market place ( July 16)", 5.25, "general"), ("Chasecheck", 2.10, "general"),
        ("Woodland", 1.05, "health"), ("CHASECHECK", 0.90, "gifts"), ("Indian Ridge", 0.75, "general"),
    ])
    other, _ = make_group([("WOODLAND", 4.00, "general")])
    before = api.get(path).json()
    rules = {"woodland": "food", "indian": "food", "vally market place": "groceries", "chasecheck": "general"}
    with closing(sqlite3.connect(database)) as fixture, fixture:
        fixture.executemany("INSERT INTO analytics_name_categories (group_id, name_key, category) VALUES (?, ?, ?)",
                            [(gid, key, category) for key, category in rules.items()])
    assert category_totals(gid) == {"food": "$12.00", "groceries": "$5.25", "general": "$2.85",
                                    "health": "$1.05", "gifts": "$0.90"}
    assert page.locator(".spend-summary>div>strong").inner_text() == "$22.05"
    assert api.get(path).json() == dict(before, analytics_name_categories=rules)
    assert category_totals(other) == {"general": "$4.00"}
    print("Passed: group name rules, dated titles, pinned General, saved categories, and group isolation")


def main():
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as p:
        port = free_port()
        base = f"http://127.0.0.1:{port}"
        env = dict(os.environ, TAB_HOST="127.0.0.1", PORT=str(port),
                   TAB_DB=str(Path(tmp) / "ledger.db"), TAB_USERS=str(Path(tmp) / "users.json"))
        proc = subprocess.Popen([sys.executable, str(Path(__file__).with_name("server.py"))],
                                env=env, stdout=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError("Test server exited during startup")
                try:
                    with urllib.request.urlopen(base + "/login", timeout=1):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("Test server took too long to start")
            browser = p.chromium.launch(channel=os.getenv("TAB_BROWSER_CHANNEL"))
            try:
                page = browser.new_page(viewport={"width": 390, "height": 844})
                check_editor(page, base)
                check_calculator(page, base)
                check_navigation(page, base)
                check_private_routing(page, base)
                check_history(page, base, env["TAB_DB"])
                check_group_analytics(page, base)
                check_spelling_in_analytics(page, base)
                check_group_name_categories(page, base, env["TAB_DB"])
            finally:
                browser.close()
        finally:
            proc.terminate()
            proc.wait(timeout=10)


if __name__ == "__main__":
    main()
