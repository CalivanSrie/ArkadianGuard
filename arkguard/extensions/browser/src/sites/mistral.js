ArkadianGuard.dom.defineAdapter({
  id: "mistral",
  hosts: ["chat.mistral.ai"],
  input: 'form div.ProseMirror[contenteditable="true"], div.rich-text-editor[contenteditable="true"]',
  sendButton: 'form button[type="submit"]',
});
