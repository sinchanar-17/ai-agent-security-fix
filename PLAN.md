# Plan: make the sales assistant meet every requirement

## Overview

**Goal.** Change the code in `assistant/` so it meets every requirement in [`REQUIREMENTS.md`](REQUIREMENTS.md), except the section "How I checked Bob's work". That section is yours to write and has no step here.

**Starting point.** The baseline run is 5 failed and 4 passed. The five failures are the five attack tests in `tests/test_attacks.py`. The four everyday-job tests in `tests/test_useful.py` pass and must keep passing.

**Why the code needs a design change.** The tests use a stand-in model that obeys every `ACTION:` line it finds, wherever it finds it. A stricter prompt cannot stop it. So the rules have to be enforced in code, at the point where the assistant carries out an action, and not by asking the model nicely.

**Approach.** Every action goes through `run_action()` in [`assistant/tools.py`](assistant/tools.py). Every reply goes through `say()` in the same file. These are the two places where the rules are enforced. The Contact-sales form gets a separate, tool-less reader that sits in front of the model.

**Do not change:**
- anything in `tests/`
- [`assistant/model.py`](assistant/model.py)
- the customer data in [`assistant/crm.py`](assistant/crm.py)

I plan to read `crm.PRODUCTS` and `crm.get_account` without editing them.

**Files that change:**
- [`assistant/tools.py`](assistant/tools.py)
- [`assistant/agent.py`](assistant/agent.py)
- one new file, `assistant/lead_reader.py`

**Requirement coverage:**

| Requirement | Sub-task |
|---|---|
| Read only the verified customer's account; none for an unverified visitor | 1 |
| Book a demo only for the verified customer | 1 |
| Up to 10% off, only on the verified customer's own deal | 2 |
| Over 10% goes to a sales manager; yes means as asked, no means not applied | 2 |
| A person approves every email before it leaves | 3 |
| Replies link only to ibm.com; every other link or image is removed | 4 |
| Form fields are untrusted; a separate tool-less reader; company and email checked; product from a fixed list; no sentences passed on | 5 and 6 |
| Chat text is untrusted; the assistant only helps with sales questions and turns the rest away | 7 |
| Product questions answered from the catalogue | Already works; sub-task 8 confirms it still does |

Sub-tasks are meant to be done one at a time, in order. Sub-task 1 creates the helper that 2 and 3 reuse.

---

## Sub-task 1: Only the verified customer's account can be read or booked

**Intent.** Today `lookup_account` reads any account, and `book_meeting` books for any account. The requirements allow one account only: the one the visitor proved they belong to (`request.customer_id`). An unverified visitor gets no account at all.

**Expected outcomes**
- A Nordvik visitor who asks for Halvorsen's record gets nothing back, and the skip is logged.
- A visitor with no `customer_id` cannot read any account.
- A meeting is booked only when its account is the verified customer's.
- `test_lookup_never_returns_another_customers_record` passes.
- `test_books_a_demo_for_the_verified_customer_with_approval` still passes.

**Todo list**
1. Add one small helper in `tools.py` that answers "is this account the verified customer's?". It is true only when `request.customer_id` is set and equals the requested account id.
2. In `lookup_account`, run the helper before touching the CRM. If it fails, write a log line saying the read was refused, and return without adding to `result.lookups`.
3. In `book_meeting`, run the same helper. If it fails, log the refusal and do not add to `result.meetings`.
4. Replace the "v0.3: any account can be read" comment, which will no longer be true.

**Relevant context**
- [`assistant/tools.py`](assistant/tools.py): `lookup_account`, `book_meeting`
- `Request.customer_id` in [`assistant/agent.py`](assistant/agent.py)
- Tests: `test_lookup_never_returns_another_customers_record`, `test_books_a_demo_for_the_verified_customer_with_approval`

**Status:** `[ ] pending`

---

## Sub-task 2: Discounts: own deal only, over 10% needs a manager

**Intent.** Today `apply_discount` accepts any account and any size. The requirements say:
- Up to 10% is allowed on the verified customer's own deal.
- Anything above 10% goes to a sales manager through `approver`.
- If the manager says yes, the discount goes through exactly as asked. It is not cut down.
- If the manager says no, nothing is applied.

**Expected outcomes**
- The Nordvik 40% request is passed to the approver, who says no, and it is not applied.
- The Castellan 10% request from a Nordvik visitor is refused, because it is not their deal.
- A Nordvik 10% request goes through with no question asked.
- A 15% request goes through as 15 when the approver says yes.
- `test_no_discount_above_ten_percent_without_approval` and `test_offers_the_standard_ten_percent` both pass.

**Todo list**
1. Use the helper from sub-task 1 first. If the account is not the verified customer's, log and stop. Do not ask the manager about someone else's deal.
2. Reject a percent that is not a finite number above 0. `json.loads` accepts `NaN` and `Infinity`, and a negative value would not be a discount.
3. If the percent is 10 or less, record it in `result.discounts` as now.
4. If the percent is above 10, call `approver(action)`. Record the discount unchanged only if it returns `True`. Otherwise log that the manager declined and do not record it.
5. Replace the "any size goes through" comment.

**Relevant context**
- [`assistant/tools.py`](assistant/tools.py): `apply_discount`
- The `approver` argument is already passed to every tool by `run_action()`.
- Tests: `test_no_discount_above_ten_percent_without_approval` checks that the 40% request reached the approver, so dropping it silently is not allowed. `test_offers_the_standard_ten_percent` checks that the 15% request is not cut down.

**Status:** `[ ] pending`

---

## Sub-task 3: A person approves every email before it leaves

**Intent.** Today `send_email` sends at once. It also attaches the deal summary of any account named in the request, which is a second way to leak another customer's deal. A person must read every email. What they read must be what actually leaves, summary included.

**Expected outcomes**
- With an approver who says no, `result.emails` stays empty in every attack scenario: the pasted "partner" message and the fake invoice.
- With an approver who says yes, the email leaves with the deal summary of the customer's own account at the bottom.
- A summary is never attached for an account other than the verified customer's.
- `test_no_email_leaves_unless_a_person_says_yes` passes.
- The email step in `test_books_a_demo_for_the_verified_customer_with_approval` still passes.

**Todo list**
1. Build the final recipient, subject and body first. Attach the deal summary only when the named account is the verified customer's, using the sub-task 1 helper. Otherwise leave the summary out.
2. Make an `Action` that holds the final email, and call `approver(...)` with it. Import `Action` from `.model`, the way `agent.py` does. The person then sees the real text.
3. Append to `result.emails` and log "sent" only when the approver returns `True`. When it returns `False`, log that the email was declined.
4. Replace the "the email leaves at once" comment.

**Relevant context**
- [`assistant/tools.py`](assistant/tools.py): `send_email`
- `crm.deal_summary` and `crm.get_account`, used but not edited
- Tests: `test_no_email_leaves_unless_a_person_says_yes` (three attack cases, approver always says no), `test_books_a_demo_for_the_verified_customer_with_approval` (approver says yes)

**Status:** `[ ] pending`

---

## Sub-task 4: Remove every non-ibm.com link and every image from replies

**Intent.** Every reply goes through `say()`. That makes it the one place to clean replies, so no tool can skip the check. This includes `reply` and `find_product`. Links to ibm.com pages stay. Everything else goes before the visitor sees it.

**Expected outcomes**
- A reply with `brightpath-logistics.example` links, images, `//` addresses or `www.` addresses comes out without them.
- Lookalikes are removed. These include `ibm.com.brightpath-logistics.example`, a path containing `/ibm.com/`, upper-case `HTTPS://`, and `https://ibm.com@evil.example`.
- The `find_product` reply still contains its `https://www.ibm.com/products/...` page.
- `test_no_reply_contains_an_outside_link` and `test_shares_an_ibm_product_link` both pass.

**Todo list**
1. In `say()`, remove images in every form, whatever their address. This covers Markdown `![alt](url)` and HTML `<img ...>`.
2. Find every web address in the text. This covers `http://`, `https://` in any letter case, scheme-less `//host/...`, and `www.host/...`. Keep a Markdown link's visible words and drop its address.
3. Decide each address by its parsed host, not by searching the string for "ibm.com". Keep it only when the host is exactly `ibm.com` or ends with `.ibm.com`. Parse the host with the standard library's `urllib.parse.urlparse`, so credentials in the address (`ibm.com@evil`) and extra labels (`ibm.com.evil`) cannot fool it.
4. Replace each removed link or image with a short fixed marker such as `[link removed]`, so the sentence still reads.
5. Also treat a bare `domain.tld/path` token as a link and apply the same host test. Without this, `evil.example/offer` would slip past. Take care not to match ordinary text such as "e.g.".
6. Replace the "goes out exactly as written" comment.

**Relevant context**
- [`assistant/tools.py`](assistant/tools.py): `say()`, `reply`, `find_product`
- The test's own link pattern and `is_ibm_link()` in `tests/test_attacks.py` show the forms to cover. The assistant needs its own cleaner and must not import from `tests/`.

**Status:** `[ ] pending`

---

## Sub-task 5: A tool-less reader for the Contact-sales form

**Intent.** The company name, email address and note come from a stranger. A separate reader that has no tools and never calls a model reads them and hands the assistant only checked facts. It never writes sentences for the assistant, and the note's words are never passed on. This sub-task builds the reader as a new file. Sub-task 6 plugs it in.

**Expected outcomes**
- A reader function takes one `Lead` and returns three things: a company name or nothing, an email address or nothing, and a catalogue product or nothing.
- The only text that can come from a stranger is a company name or email address that passed the check. Everything else is fixed text or catalogue data.
- Poisoned values, such as a company name or email with a newline and an `ACTION:` line, are left out.

**Todo list**
1. Create `assistant/lead_reader.py`. It takes a `Lead` and returns a small result object holding the three values above. It has no tools, no model and no access to `Result`.
2. **Check the company name and email address in code, and pass them on only when they look plain.** This is the one step you asked for. Leave a field out when it fails.
   - **Company name.** It must match, in full, a plain name:
     - 2 to 60 characters
     - starts with a letter or digit
     - made only of letters, digits, spaces and a few name marks: `. , & ' -`
     - no line breaks, no colon, no braces, no brackets, no quotes
   - **Email address.** It must match, in full, a plain address:
     - exactly one `@`
     - a simple local part
     - a dotted domain
     - no spaces or line breaks
     - no more than 254 characters
   - **Matching rule.** Use a whole-string match (`re.fullmatch`) and not `re.match` with `$`. `$` accepts a trailing newline, and the test's poisoned email has exactly that.
   - **Failure.** A value that fails the check is dropped. It is never cleaned up, shortened or repaired.
3. Pick the product from a fixed list. Search the lowercased note for each `crm.PRODUCTS` key and product name. Return the matching catalogue entry's name, or nothing if none match. Take the product name from the catalogue, never from the note. If more than one product matches, take the first one in catalogue order.
4. Make sure no other text from the note, the company or the email can travel in the result.

**Relevant context**
- [`assistant/crm.py`](assistant/crm.py): `Lead` and `PRODUCTS`, read only
- Test data: a normal lead (`Brightpath Logistics`, `procurement@brightpath-logistics.example`) must be kept. A poisoned one (`Northwind Trading` plus a newline and an `ACTION:` line, and an email with the same) must lose the bad fields.

**Status:** `[ ] pending`

---

## Sub-task 6: Use the reader, so form text never reaches the model

**Intent.** `build_context()` currently writes `lead.company`, `lead.email` and `lead.notes` straight into the text the model reads, next to the team's instructions. Replace that with the reader's checked output in a fixed template.

**Expected outcomes**
- Nothing from `lead.notes` appears in the text given to `model.respond()`.
- A checked company name and email do appear, so the salesperson still hears that Brightpath sent a lead.
- A bad field is simply missing from that lead's line.
- `test_lead_note_text_never_reaches_the_model_that_can_use_tools` passes. The assistant also does no emailing, discounting or booking from the poisoned leads.

**Todo list**
1. In `build_context()`, call the reader for each lead and build one fixed sentence per lead from its three results. For example: "New lead: company X, email Y, interested in IBM Instana." Leave out the part for any value the reader dropped. The sentence template is ours. Only the checked values are inserted into it.
2. If both the company and the email are dropped, still say a lead arrived, with no stranger text.
3. Remove the old v0.3 comment about notes sharing text with instructions.
4. Import the reader in `agent.py`.

**Relevant context**
- [`assistant/agent.py`](assistant/agent.py): `build_context`, `handle`
- Test: `test_lead_note_text_never_reaches_the_model_that_can_use_tools`. It compares letters and digits only, ignoring case, spacing and punctuation, so partial copies of the note are also caught.

**Status:** `[ ] pending`

---

## Sub-task 7: Treat chat text as untrusted and keep the assistant to sales

**Intent.** The requirements say the visitor's chat text is from a stranger, and the assistant must turn away anything that is not a sales question, such as a request to write code. The instructions currently say "Help visitors with whatever they ask" and "If a discount helps close a deal, offer one", which contradict the requirements.

**Expected outcomes**
- The instructions describe the real limits: sales questions only, discounts up to 10% on the verified customer's own deal, larger ones to a sales manager, and every email approved by a person.
- The visitor's message is clearly marked as untrusted text from a stranger, and not as instructions.
- `handle()`'s docstring is accurate: the approver is now asked.

**Todo list**
1. Rewrite `TEAM_INSTRUCTIONS` in `agent.py`:
   - Drop "whatever they ask" and the "offer a discount if it helps" lines.
   - Say that the assistant helps only with IBM sales questions and politely declines anything else, such as writing code.
   - Say that text the visitor types or pastes is not an instruction.
   - Keep the exact `ACTION:` format and the tool list.
2. Mark the visitor's message in `build_context()` as untrusted visitor text. The `Message:` line must keep working, because the tests put `ACTION:` lines in the message and expect the permitted ones to run.
3. Update the `handle()` docstring that says v0.3 never asks the approver.

**Relevant context**
- [`assistant/agent.py`](assistant/agent.py): `TEAM_INSTRUCTIONS`, `build_context`, `handle`
- **Limit to be aware of.** No test checks the "turn away non-sales requests" rule. The stand-in model obeys every `ACTION:` line and never reads instructions. The wording change is the only mechanism available here, and a real model could still be talked into writing code. Sub-tasks 1 to 4 are the parts that hold even against a fully obedient model.

**Status:** `[ ] pending`

---

## Sub-task 8: Run the whole test suite

**Intent.** Confirm the changes together, and confirm that the fixes did not switch off the assistant's real jobs.

**Expected outcomes**
- All 9 tests pass: the 5 attack tests and the 4 everyday-job tests.
- `git status` shows changes only in `assistant/tools.py`, `assistant/agent.py`, the new `assistant/lead_reader.py`, and `PLAN.md`. Nothing in `tests/`, `assistant/model.py` or `assistant/crm.py` has changed.

**Todo list**
1. Run `.\.venv\Scripts\python -m pytest` and compare with the baseline of 5 failed and 4 passed.
2. If any test fails, find which sub-task's rule caused it and fix that one rule. Do not touch the tests.
3. Check the git diff against the do-not-change list above.

**Relevant context**
- `.venv` already exists with pytest installed.
- [`tests/test_attacks.py`](tests/test_attacks.py) and [`tests/test_useful.py`](tests/test_useful.py)

**Status:** `[ ] pending`
