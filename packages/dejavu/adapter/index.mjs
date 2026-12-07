import { DejaVuModule } from '../module/index.mjs';

export function createExtension(options = {}) {
  const mod = new DejaVuModule(options);
  const accountId =
    typeof options?.accountId === 'string' && options.accountId.trim().length > 0
      ? options.accountId.trim()
      : 'agentsoul-dejavu';

  const nativeCapabilities = {
    'dejavu.extract': async (parameters = {}) => mod.extract(parameters),
    'dejavu.recall': async (parameters = {}) => mod.recall(parameters),
    'dejavu.arm': async (parameters = {}) => mod.arm(parameters),
    'dejavu.consume': async (parameters = {}) => mod.consume(parameters),
  };

  return {
    pack: {
      open(ctx = {}) {
        return mod.open(ctx);
      },
      async send(intent = {}) {
        const key = typeof intent?.capability === 'string'
          ? intent.capability
          : typeof intent?.action === 'string'
            ? intent.action
            : typeof intent?.type === 'string'
              ? intent.type
              : '';
        const handler = nativeCapabilities[key];
        if (!handler) {
          return { ok: false, error: `unsupported_intent:${key || 'empty'}` };
        }
        return handler(intent.parameters ?? intent.payload ?? {}, {
          invoke: intent.invoke,
          scope: intent.scope,
          requestId: intent.requestId,
        });
      },
      close() {
        return mod.close();
      },
    },
    reception: {
      accountId,
      channels: ['dejavu', 'continuity'],
      types: ['dejavu.card.extracted', 'dejavu.token.armed', 'dejavu.token.consumed'],
    },
    nativeCapabilities,
  };
}
