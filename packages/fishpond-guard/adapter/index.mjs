/**
 * SurfCore small-adapter entry for agentsoul-fishpond-guard.
 * Synchronous, side-effect-free constructor per surfcore.extension-entry/1.
 */
import { createFishpondDecider, FishpondOutbox } from '../module/index.mjs';

export function createExtension(options = {}) {
  const dataDir = typeof options?.dataDir === 'string' && options.dataDir ? options.dataDir : null;
  const decider = createFishpondDecider();
  let outbox = null;
  let openCtx = null;

  function getOutbox() {
    if (!outbox) outbox = new FishpondOutbox(dataDir);
    return outbox;
  }

  const nativeCapabilities = {
    'fishpond.decide': async (parameters) => decider.decide(parameters),
    'fishpond.outbox.begin': async (parameters) => getOutbox().begin(parameters),
    'fishpond.outbox.settle': async (parameters) => getOutbox().settle(parameters),
  };

  const pack = {
    identity: {
      publisher: 'agentsoul',
      name: 'agentsoul-fishpond-guard',
      version: '1.0.0',
      source: 'agentsoul',
      channel: 'fishpond-guard',
    },
    capabilities: {
      timing: 'sync-and-async',
      shape: 'request-response',
      identityMode: 'local-service',
      direction: 'bidirectional',
      frequency: 'on-demand',
      modality: ['text', 'json'],
    },
    open(ctx) {
      openCtx = ctx || null;
      return { ok: true };
    },
    async send(intent) {
      const action = intent?.action;
      const capId = action?.capability || action?.capabilityId;
      if (capId && Object.hasOwn(nativeCapabilities, capId)) {
        const value = await nativeCapabilities[capId](action.parameters || {}, {
          scope: action.scope || {},
          requestId: intent?.id || null,
        });
        return { status: 'delivered', value };
      }
      return {
        status: 'failed',
        error: {
          code: 'fishpond_guard.unsupported_action',
          message: 'Unsupported action for agentsoul-fishpond-guard.',
          retryable: false,
        },
      };
    },
    close() {
      openCtx = null;
      if (outbox) {
        outbox.close();
        outbox = null;
      }
      return { ok: true };
    },
  };

  const reception = {
    accountId: 'agentsoul-fishpond-guard',
    channels: ['fishpond-guard'],
    types: ['fishpond.message.incoming', 'fishpond.outbox.receipt'],
  };

  void openCtx;

  return {
    pack,
    reception,
    nativeCapabilities,
  };
}
