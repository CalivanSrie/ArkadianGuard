ArkadianGuard.dom.defineAdapter({
  id: "chatgpt",
  hosts: ["chatgpt.com"],
  input: 'form div.ProseMirror[contenteditable="true"], div[contenteditable="true"][data-composer-markdown]',
  sendButton: 'form button[type="submit"]',
  otherEditorsSave: true,
});
