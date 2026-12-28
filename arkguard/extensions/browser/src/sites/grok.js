ArkadianGuard.dom.defineAdapter({
  id: "grok",
  hosts: ["grok.com"],
  input: '[data-testid="chat-input"] [contenteditable="true"], div[data-query-bar-editor][contenteditable="true"]',
  sendButton: 'button[data-testid="chat-submit"], button[data-composer-action="send"], form button[type="submit"]',
});
