ArkadianGuard.dom.defineAdapter({
  id: "copilot",
  hosts: ["copilot.com"],
  input: '#m365-chat-editor-target-element, [data-lexical-editor="true"][contenteditable="true"]',
  sendButton: 'button.fai-SendButton, button[type="submit"]',
  mainSendButton: "button.fai-SendButton",
  anyButtonMaySend: true,
  sendsWhileTyping: true,
});
