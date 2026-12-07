import { MoLedgerModule } from '../module/index.mjs';

export function createExtension(options = {}) {
  const mod = new MoLedgerModule(options);
  const accountId =
    typeof options?.accountId === 'string' && options.accountId.trim().length > 0
      ? options.accountId.trim()
      : 'agentsoul-mo-ledger';

  const nativeCapabilities = {
    'mo.append': async (parameters = {}, meta = {}) => mod.append(parameters, meta),
    'mo.promise': async (parameters = {}, meta = {}) => mod.promise(parameters, meta),
    'mo.list': async (parameters = {}) => mod.list(parameters),
    'mo.trace': async (parameters = {}) => mod.trace(parameters),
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
      channels: ['mo-ledger', 'governance'],
      types: ['mo.entry.appended', 'mo.promise.recorded'],
    },
    nativeCapabilities,
  };
}
