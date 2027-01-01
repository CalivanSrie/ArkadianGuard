# ArkadianGuard browser extension (phase C)

**Status: Pre-release / Non-official** (`0.9.4-alpha.1`). In the Chrome Web Store and in Microsoft Edge Add-ons. Switched on for 8 AI chat sites and tried on them in a real browser on 2026-12-12. The fixes made after that try passed on Gemini, Perplexity, DeepSeek and Grok on 2026-12-24, and against real editors (Lexical, ProseMirror, Quill) on local pages. On ChatGPT, a plain message and the warning box were tried again on 2026-12-27. Claude, Copilot and Mistral have not been tried again.

This file is also in the package. Its paths are those of the source folder `extensions/browser`: in the package, the content of `src/` is at the top, and the build script and the tests are left out.

It runs on your own device and sends nothing to the developer. **It is an aid and does not catch everything. Check your text yourself before you send it; what you send, run or allow is your responsibility.** It comes as it is, without warranty (`legal/TERMS-OF-USE.md`).

## What it does

Before text leaves a listed AI chat page (Send, Enter, or a paste or drop into the chat box), the extension scans it on this device with the ArkadianGuard WebAssembly engine.

- If secrets or personal data are found, a dialog shows the **kinds** found (rule ids and counts, never the values). Nothing changes until you choose:
  - **Replace, then press send**: the chosen kinds are replaced with `[[ARKGUARD:<rule>:<n>]]` placeholders in the box. Nothing is sent yet: the focus goes back to the box, and you press send again. That press is checked again; the placeholders themselves are not reported a second time, but a value typed right before or after one is. Only the found values change, so paragraphs stay as you wrote them. If the site's editor does not take the replaced text (about 1.5 s, longer in a slowed tab), or you type meanwhile, you are told and nothing is sent.
  - **Send unchanged**: your explicit choice to send the original text.
  - **Keep editing**: nothing is sent.
- If the engine fails or refuses, the dialog says the text was **not checked**. It never claims a check that did not happen.
- Files chosen, dropped or pasted, anywhere on the page: plain-text files (up to 1 MB, UTF-8) are scanned, and you are asked before a file with a finding is attached; any other file (PDF, Office, images, archives, unknown) gets a clear "not scanned" warning. Files are never changed.
- The placeholder values are never stored, logged or written into the page. There is no restore feature in this step.

## Site list

The site list (`src/sites/sites.json`) has 8 sites. Each one has an adapter in `src/sites/<id>.js`. The selectors come from a live check of the real pages on 2026-12-12 (Chrome 158, signed in, not in English). Labels such as `aria-label` change with the language, and generated class names change with each release, so neither is used.

| Site | Address | Chat box | Send button |
|---|---|---|---|
| ChatGPT | `chatgpt.com` | ProseMirror editor in the form | `form button[type="submit"]` |
| Claude | `claude.ai` | `[data-testid="chat-input"]` | `button[data-testid="chat-input-send"]` |
| Gemini | `gemini.google.com` | Quill editor in `rich-textarea` | `gem-icon-button.send-button button` |
| Microsoft Copilot | `copilot.com` (`copilot.microsoft.com` redirects there only for accounts Microsoft has moved; it is not on the list) | `#m365-chat-editor-target-element` (Lexical) | `button.fai-SendButton`; gone from the site on 2026-12-26, so every button press is checked |
| Perplexity | `www.perplexity.ai` | Lexical editor | none stable: see below |
| DeepSeek | `chat.deepseek.com` | `textarea[name="search"]` | `div[role="button"].ds-button--primary` |
| Mistral Le Chat | `chat.mistral.ai` | ProseMirror editor in the form | `form button[type="submit"]` |
| Grok | `grok.com` | editor inside `[data-testid="chat-input"]` | `button[data-testid="chat-submit"]` |

How a send is guarded on every site:
- The box checked is the one you typed in. For a click, it is the box in the same form as the button, or the only box with text. If the extension cannot tell which box, nothing is sent.
- A filled text area or editor in the same form that is not the chat box, such as "edit message", is checked too, on click, submit and Enter. Enter there is checked and then replayed; if the site does nothing with it, a new line is added.
- If the site's own send button sits in a form that holds only such an editor, a filled chat box outside that form is checked too. A box tied to a form only by its `form` attribute counts as part of it, and a filled editor inside or around another one is checked if its text differs.
- If another box of the form is filled while the check runs, nothing is sent and you are told.
- If something on the page breaks the check itself, the key, press, paste, drop or file is stopped and you are told.
- On a page with no chat box (sign-in, settings) a form is left alone unless a text area or editor in it holds text: that text is checked. If only one outside the form holds text, the form is stopped, because it may be a chat box the extension no longer knows.
- Enter in an empty box is left alone, unless another box in the same form holds text: that text is checked first, then Enter is replayed. Enter while a suggestion menu of the box is open is checked and then replayed, so it picks the suggestion and does not send. Every filled box in the form is checked before a replay.
- A site that submits its form a moment after the approved press (within 1 s) is let through once, only if the text is exactly the checked text.
- After the check, the button you pressed is pressed again. Enter presses a send button only when it is the one enabled send button for that box, and no other box with text could go with it. Otherwise you are asked to press send yourself.
- Any submit button in the chat box's form, and Enter or Space on a send button (with their keyup and keypress), are checked while the box holds text. Other buttons in the form, such as attach or model pickers, are left alone.
- Enter with no single send button of its own (for example two send buttons in the form) is replayed into the box instead, when no other box with text shares its form.
- If the checked text is still in the box 2.5 s after your Enter was passed on, you are told, so an Enter the site ignored is never silent.
- **Replace** does not send by itself. A live test showed four sites sending their old copy, secret included, when send was pressed right after the text was written: their editors take the new text a moment later. The extension cannot read an editor's own copy, only the page text, so it leaves the send to you.
- A file drop you do not attach is handed to the page as an empty drop, so the site's drop area closes with nothing attached.
- If the site re-draws the send button during the check, the one enabled send button of that box is pressed instead. If there is not exactly one, you are asked to press send yourself.
- Ctrl+Enter, Alt+Enter and Cmd+Enter in the box are checked first, then replayed into the box. They are never turned into a send. The extension cannot tell whether the site acted on a replayed key.
- Invisible marks (zero-width spaces and joiners, direction marks, soft hyphens, tag characters, variation selectors, filler letters) are dropped before the scan of typed text, pastes and files, so a secret split by one is still found. Text that holds such marks is also scanned as it is, and the dialog names the kinds from both scans. **Replace** removes the marks inside the found values; marks elsewhere stay, so emoji are kept.
- A file dropped on a file field is put in that field after the check, if the page leaves the drop to the browser. If the files in a field change during the check, the new ones are checked too.
- A paste with no plain text, and anything pasted, dropped or chosen while a check runs, is left out, and you are told.

**Perplexity** has no stable send-button selector: its button has only a translated label and generated classes. While its box holds text, **every** button press on the page is checked first and then pressed again, and Enter is checked and then replayed into the box. A link, a press while the box is empty, or a button that says it opens a menu or popup (such as attach) passes untouched. The cost: pressing another button (model, new thread) while the box holds text waits for the check, and if a secret is found you are asked first. The extension cannot tell whether Perplexity accepted the replayed Enter. If nothing is sent, press the send button.

Adding a site means: an entry in `sites.json` (`id`, `name`, `matches` as `https://host/*`, `checked` date of the live check) and an adapter `src/sites/<id>.js` that calls `ArkadianGuard.dom.defineAdapter({ id, hosts, input, sendButton })`. Optional settings:
- `sendKeys`: extra send gestures such as `[{ "key": "Enter", "ctrlKey": true }]`. Plain Enter always counts.
- `allowTextContentWrite: true`: only if the site's editor accepts a plain text write when the normal write fails. Otherwise nothing is sent.
- `mainSendButton`: the only button Enter may press, when `sendButton` is broader (Copilot). If it is not ready, Enter is replayed into the box.
- `sendButtonUnknown: true`, in place of `sendButton`: the Perplexity mode above.

Patterns name one exact https host; `*.` wildcards are refused. The build turns each entry into a content script for that site only, run at `document_start`.

### Before trusting it on a site

The tests run on small fake pages built from the report of that check. They show that the selectors and the logic fit that report. They cannot show that a site still looks like that, or that it accepts a replayed press or Enter and the replaced text. Try each site in a real browser:
1. Send a clean message with Enter, then with the send button.
2. Type `password=hunter2` and press Enter. The dialog should appear, and **Keep editing** should send nothing.
3. Choose **Replace, then press send**. The placeholder should appear and nothing should be sent. Press send: the placeholder should be sent, never the secret. A box that refuses shows "did not take the replaced text": nothing is sent then.
4. Try Ctrl+Enter, a paste, a dropped text file and a chosen file.
5. On Perplexity, check that Enter sends after a clean check, that its send button with a secret still shows the dialog, and that the attach menu opens at once.

If a site changes its page so that no known send button is found for a filled chat box, every button press is checked while the box holds text, and the popup says so. Text already found clean, or allowed for that button, is not checked again until it changes. If the chat box itself is no longer found, an editor you typed in is still checked on a button press or Enter. Re-check the sites after a site redesign; the date of the last check is in `sites.json`.

## Try it locally (unpacked)

1. Build the engine: `cargo build -p arkguard-wasm --target wasm32-unknown-unknown --release` (from `arkguard/`).
2. Build the extension: `node scripts/build.mjs` (from this folder). The output goes to `dist/` (ignored by git; the `.wasm` is never committed).
3. Chrome or Edge: open `chrome://extensions` or `edge://extensions`, turn on Developer mode, choose **Load unpacked**, pick `dist/`.

Reload tabs that were open before you loaded or updated the extension.

The popup asks the page's own checker, once a second while the popup is open:

| Popup says | When | What to do |
|---|---|---|
| Checked here: <site> | the checker answered, a test check went through the engine, it sees the chat box and a send button it knows | nothing |
| Checked on send only: Microsoft Copilot | the same, on Copilot, which also sends the text to its own suggestion service **while you type** | do not type secrets there; paste them, because a paste is checked before it goes into the box |
| Only the chat box is checked: ChatGPT | the same, on ChatGPT, while another text box is open on the page, such as its writing box. ChatGPT saves that box to its server **while you write** | do not type or paste secrets in that box |
| Chat box found: type a word to confirm | the chat box is empty and no known send button is on the page. Claude and ChatGPT show theirs only after you type | type a harmless word, keep it in the box and open the popup again |
| Send button not recognised yet | the chat box holds text but no send button is known for it. Enter is checked, and so is every button press while the box holds text | sending is still checked; you may be asked on other buttons too |
| No chat box seen yet | the checker runs but sees no chat box: sign-in, settings, still loading, a chat box inside a frame, or a changed site | if you can see a chat box, treat it as not checked |
| Not checked here yet | a listed site whose checker did not answer: still loading, or the tab is older than the extension | wait or reload the page |
| Not checked: the check does not work | the checker runs, but the test check failed | reload, then reinstall the extension |
| Not checked: sending is stopped | the checker could not start, so it stops sending, pasting and attaching | reload the page |
| Not checked here | the site is not on the list | nothing is scanned there |

"Checked here" says what the checker sees, not that the site sends nothing in another way. Only a test with a fake secret shows that.

## Tests

`node --test extensions/browser/test/*.test.mjs` (Node 22, from `arkguard/`). The tests use the real `.wasm` from `target/` (or `ARKGUARD_WASM`).

## Permissions and privacy

- `activeTab` only: lets the popup read the address of the tab you clicked the toolbar button on, to tell you whether it is checked. The popup then asks the content script in that tab, which needs no further permission. No host permissions. Content scripts are added per listed site only, and each one gives the extension access to that one site: Chrome lists the 8 sites when the extension is installed.
- No network requests of its own, no remote code, no analytics, no storage. Text lives in memory only: some of it, such as the text checked last, until the page is reloaded or closed.
- Extension pages use a strict policy: `script-src 'self' 'wasm-unsafe-eval'` (the engine is WebAssembly), `connect-src 'self'` (to read its own packaged files), everything else `'none'` or `'self'`.

## Limits (Manifest V3)

- It works on the page itself: it cannot read or change request bodies, so text a site sends by other means is not seen.
- It cannot see what a site does before Send (for example drafts saved in the background, or files uploaded the moment they are chosen).
- Files a site picks without a file field on the page are not seen: file fields never added to the page, fields inside closed shadow roots, and the `showOpenFilePicker` file picker.
- Frames embedded in the page are not checked, only the page itself.
- Shadow roots: a form submitted inside one is not seen, because that event does not reach the page's window; Enter and button presses inside an open one are. If the site's own send button is pressed and the only filled chat box is in a shadow root the button is not in, the send is stopped with "could not read the chat box". This does not cover Perplexity, which has no known send button.
- A secret that one invisible mark sets apart from the word before it and another mark splits is not found: the text is scanned without its marks and as it is, not in every mix of the two.
- An edit box (or any other editor on the page) is checked on a button press or Enter only after you typed or pasted in it. Text that was already in it and that you did not touch is not checked. On Enter there, a secret you already chose to keep in that field is not asked about again; a new one is. A secret pasted or typed in the short time while Enter is held goes in up to a second later, so the site cannot send it with that Enter. What you type, delete or paste while Enter is held for the check, and caret keys, are done behind it, in order. Two things are not held: letters from an input method that sends no key presses, and a mouse click elsewhere in the text, so the line break can land after those letters, at the clicked place, or over text you selected in that moment. On a Mac, Ctrl+A and Cmd with a caret key act differently in that moment. Enter that sends from a plain `<input>` field is not checked.
- Presses on something that is not a button (no `button` element and no `role="button"`), and on buttons that say they open a menu, are not checked.
- A button whose whole label is "Cancel" in one of the listed languages does not check the edit box. Close, Discard and similar buttons do, so they can ask first.
- Copilot sends what you type to `substrate.office.com` for suggestions before you press send (seen on 2026-12-26). The extension does not stop that. Blocking it would need a new browser permission to block requests, with a new permission notice for everyone, and would break when Microsoft changes the address.
- ChatGPT saves what is in its writing box to its own server while you write, without any send (seen on 2026-12-27). The extension checks Enter and button presses there, but does not stop the saving. The popup says so while such a box is open.
- Text pasted into a field outside the chat box is not checked, unless files are pasted with it.
- Text dragged and dropped anywhere outside the chat box is stopped; drop it into the chat box to have it checked.

## Not confirmed yet

- On ChatGPT, Claude, Copilot and Mistral: the fixes made after the try of 2026-12-12 (Replace by range, placeholders not reported again, the "still in the box" notice, Enter on Copilot).
- On all 8 sites: the later fixes (edit boxes, suggestion menus, forms without a chat box, late submits, files dropped on a file field, text pasted with files, the "left out" notice). They were tested on small fake pages only.
- On ChatGPT: whether the popup recognises every kind of writing box and edit box of the site. It treats any visible text box other than the chat box, and a second box that looks like the chat box, as one that is saved. A box inside a shadow root is not seen.
- Why Enter on Copilot got through once on 2026-12-26 while the site showed its own verification step.
- Why Copilot ignored Enter in that try. The two likely causes are both handled, but neither was seen on the site.
- Sites that upload files on choose or autosave drafts before Send.
- Firefox (event page background, optional host permissions).