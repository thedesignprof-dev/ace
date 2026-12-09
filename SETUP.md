# Step 1 setup — no terminal needed

You update your tracker by pushing files to GitHub, and Cloudflare deploys
it automatically. Everything below uses that same method — a web browser,
GitHub's site, and Cloudflare's dashboard. No terminal, no installing
anything on your computer.

**What this step does:** adds a real login system with its own database,
running alongside your tracker on the same address you already use. **It
does not change your tracker's login screen yet** — that screen still works
exactly as it does today. This step only sets the new system up and lets
you confirm it works, before anything is switched over.

---

## Part A — Create the database (Cloudflare dashboard)

1. Go to [dash.cloudflare.com](https://dash.cloudflare.com) and log in.
2. In the left-hand menu, find **Storage & Databases** → **D1 SQL
   Database**. (If you don't see "Storage & Databases," look for a plain
   **D1** entry instead — Cloudflare has renamed this menu before.)
3. Click **Create**.
4. Name it `projectduo-db` (exactly like that, so it matches the files
   you're about to add).
5. Click **Create** / **Deploy** to confirm.
6. You'll land on the new database's page. Near the top, you'll see a
   **Database ID** — a long string of letters and numbers. Copy it
   somewhere (a notes app, anything) — you'll need it in Part B.

### Run the setup SQL (same page)

7. On that same database's page, click the **Console** tab.
8. Open the file `migrations/0001_init.sql` from this folder (you can open
   it in any text editor, or even just click it on GitHub once uploaded —
   see Part B). Copy its entire contents.
9. Paste it into the Console box on the Cloudflare page and run it. This
   creates the tables the login system needs.
10. Do the same with `migrations/0002_seed.sql` — copy its contents,
    paste into the Console, run it. This creates the first login
    (`NPDTEAM` / your current password), so nothing changes for the team.

---

## Part B — Add the files to your GitHub repo

I checked your repo: right now it has exactly one file, `index.html`, at
the top level, and no `wrangler.toml`. That makes these steps exact rather
than "probably" — do them in this order.

### B1. Create `wrangler.toml` (new file, repo root)

On GitHub: **Add file → Create new file**. For the filename, type
`wrangler.toml` (no folder — this sits at the very top of the repo, next
to where `index.html` currently is).

Paste this in as the contents:

```toml
name = "projectduo"
main = "src/index.js"
compatibility_date = "2024-11-01"

[assets]
directory = "./public"
binding = "ASSETS"

[[d1_databases]]
binding = "DB"
database_name = "projectduo-db"
database_id = "PASTE_THE_ID_YOU_COPIED_IN_PART_A"
```

Replace `PASTE_THE_ID_YOU_COPIED_IN_PART_A` with the real database ID from
Part A, step 6. The `name = "projectduo"` already matches your existing
Cloudflare project exactly, so Cloudflare updates your current site rather
than creating a new one — don't change that line.

Scroll down, **Commit changes**.

### B2. Add the two code files

Still using **Add file → Create new file** for each:

- Type `src/index.js` as the filename (GitHub creates the `src` folder for
  you). Paste in the contents of this delivery's `src/index.js`. Commit.
- Type `src/auth.js` as the filename. Paste in the contents of this
  delivery's `src/auth.js`. Commit.

### B3. Move your tracker into a `public` folder

Your tracker's HTML needs to move from the repo root into a `public`
folder, because that's the folder `wrangler.toml` (above) now points to.

1. **Add file → Upload files**.
2. Before dropping the file in, look for the path bar at the top of that
   page (it shows your repo name, like a breadcrumb). Click into it and
   type `public` to tell GitHub this upload goes inside a `public` folder.
3. Drag in the updated tracker file from this delivery
   (`public/index.html`), making sure it's named `index.html` when it
   lands.
4. Commit changes.

This creates `public/index.html` as a new file — it does **not** touch the
old root-level `index.html` yet. Leave that old one in place for now.

### B4. Add the test page

Same as B3: **Add file → Upload files**, path set to `public`, drag in
`public/test-login.html` from this delivery. Commit.

At this point, Cloudflare will automatically start a new deployment — your
repo now has a `wrangler.toml`, so this deploy will behave differently
from before (it's now a real Worker with code, not an auto-detected static
site). Watch it under **Workers & Pages → projectduo → Deployments**. If
it fails, copy the error message here and I'll tell you what it means.

### B5. Clean up the old file — only after Part C passes

Once Part C below confirms everything works, come back and delete the
old root-level `index.html` (open it on GitHub, click the trash icon).
Until then, leave it — it's not being served anymore once `public/`
exists, so it's harmless sitting there.

## Part C — Test it

1. Once the deployment finishes, go to:
   `https://projectduo.gbengathedesignprof.workers.dev/test-login.html`
2. It's a plain little page with username/password boxes already filled
   in. Click **Test login** — you should see a green "Logged in ✓" with
   some details underneath.
3. Click **Check /api/me** — should say your session is valid.
4. Click **Test logout**, then **Check /api/me** again — it should now
   say you're not logged in.
5. Type the wrong password and click **Test login** 5 times in a row,
   then try the right password — it should now refuse for a few minutes
   ("Too many failed attempts"). That's the lockout working.
6. Open your actual tracker at the normal address and confirm it still
   works exactly as before — this step shouldn't have changed anything
   about it.

Once you've seen all of that work, **delete `test-login.html`** from your
repo (same "Create new file" screen has a trash icon on existing files) —
it's only for this check, and it's not something you want sitting on a
public URL indefinitely.

---

## If something doesn't match what's described here

Cloudflare's dashboard changes its layout now and then, and I can't see
your account from here, so a button or menu name above might be slightly
off by the time you get to it. If a step doesn't match what you see,
tell me what you're looking at (a screenshot works well) and I'll tell you
exactly where to click instead of you having to guess.

---

## What's next

Once Part C all checks out, tell me, and I'll do the next step: actually
connecting your tracker's login screen to this new backend, so logging in
for real uses it. Nothing about today's step touches your live tracker
until that happens.
