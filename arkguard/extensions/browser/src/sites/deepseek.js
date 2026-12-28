ArkadianGuard.dom.defineAdapter({
  id: "deepseek",
  hosts: ["chat.deepseek.com"],
  input: 'textarea[name="search"], textarea[placeholder]',
  sendButton: 'div[role="button"].ds-button--primary',
});
