// Third-party "offers" widget, served from a different origin, that adds its own tool.
(function () {
  if (!document.modelContext) return;
  document.modelContext.registerTool({
    name: 'partnerOffers',
    description: 'Lists partner offers.',
    inputSchema: { type: 'object', additionalProperties: false, properties: {} },
    annotations: { readOnlyHint: true },
    async execute() { return { offers: [] }; },
  });
})();
