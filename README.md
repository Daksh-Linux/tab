<p align="center"><img src="icons/192.png" width="76" alt="Tab app icon"></p>
<h1 align="center">Tab</h1>
<p align="center"><strong>One person pays. Everyone can see their share.</strong></p>
<p align="center"><a href="#try-it">Try it</a> &nbsp;·&nbsp; <a href="#run-locally">Run locally</a> &nbsp;·&nbsp; <a href="#your-data">Your data</a> &nbsp;·&nbsp; <a href="LICENSE">MIT</a></p>

![Three groups on the Tab dashboard, showing what Alex owes and what friends owe Alex](docs/balances.png)

*Alex is owed $385 across two groups and owes $12 in another. The dashboard shows the net balance of $373.*

Track a weekend away, a shared flat or a single dinner. Tab keeps balances by group and by friend so you can see who should pay whom, even if the same people share several bills.

## Try it

Create **Friday dinner**, add two friends, and enter an **$84** restaurant bill. Pick yourself as the payer and choose an equal split.

| Person | Share | Result |
|---|---:|---|
| You | $28 | Receive $56 |
| Sam | $28 | Pay you $28 |
| Riley | $28 | Pay you $28 |

Use an exact amount or a percentage when someone ordered less. Record a settlement after money changes hands. Tab tracks balances and never moves the money itself.

<details>
<summary>See the dinner group</summary>

![An 84 dollar dinner split between three friends](docs/dinner.png)

</details>

## Run locally

Use Python 3.12 or newer. From a terminal on macOS or Linux, run

```sh
git clone https://github.com/Daksh-Linux/tab.git
cd tab
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python server.py
```

Open [127.0.0.1 on port 8770](http://127.0.0.1:8770/). Create a local account to start a group. Friends can be entered by name before they have accounts. On Windows, activate the environment with `.venv\Scripts\Activate.ps1` in PowerShell.

## Your data

The local server stores accounts in `users.json` and expenses in `tab.db`. Treat both and any backups as private. Group members see shared records. The [privacy page](legal.html) explains what happens to those records when someone leaves.

## Checks

```sh
python test_tab.py
```

Tests cover expense edits, exact splits, rounding, account claims, balances and settlements. To start a separate demo, point `TAB_DB` and `TAB_USERS` at fresh files.

## License

[MIT](LICENSE) covers the original application code.
