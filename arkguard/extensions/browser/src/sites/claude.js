ArkadianGuard.dom.defineAdapter({
  id: "claude",
  hosts: ["claude.ai"],
  input: '[data-testid="chat-input"], form div.ProseMirror[contenteditable="true"]',
  sendButton: 'button[data-testid="chat-input-send"], form button[type="submit"]',
});
