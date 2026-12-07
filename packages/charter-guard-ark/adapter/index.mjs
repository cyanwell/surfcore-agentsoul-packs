/**
 * SurfCore small-adapter entry for agentsoul-charter-guard-ark.
 * Synchronous, side-effect-free constructor per surfcore.extension-entry/1.
 */
import {
  auditCharterGuard,
  evaluatePersonaBudget,
  exportArk,
  verifyArk,
} from '../module/index.mjs';

export function createExtension(options = {}) {
  const dataDir = typeof options?.dataDir === 'string' && options.dataDir ? options.dataDir : null;
  let openCtx = null;

  const nativeCapabilities = {
    'guard.audit': async (parameters) => auditCharterGuard(parameters),
    'persona.budget': async (parameters) => evaluatePersonaBudget(parameters),
    'ark.export': async (parameters, { scope } = {}) => {
      if (scope?.isOwner !== true) {
        return {
          ok: false,
          blocked: true,
          reason: 'owner_required',
          errors: ['ark.export requires scope.isOwner === true.'],
        };
      }
      return exportArk(parameters, dataDir);
    },
    'ark.verify': async (parameters) => verifyArk(parameters, dataDir),
  };

  const pack = {
    identity: {
      publisher: 'agentsoul',
      name: 'agentsoul-charter-guard-ark',
      version: '1.0.0',
      source: 'agentsoul',
      channel: 'charter-guard',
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
          code: 'charter_guard.unsupported_action',
          message: 'Unsupported action for agentsoul-charter-guard-ark.',
          retryable: false,
        },
      };
    },
    close() {
      openCtx = null;
      return { ok: true };
    },
  };

  const reception = {
    accountId: 'agentsoul-charter-guard-ark',
    channels: ['charter-guard'],
    types: ['charter.audit.request', 'ark.operation.request'],
  };

  void openCtx;

  return {
    pack,
    reception,
    nativeCapabilities,
  };
}
