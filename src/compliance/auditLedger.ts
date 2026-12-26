/**
 * /src/compliance/auditLedger.ts
 * Append-Only Immutable Audit Ledger (SHA-256 Hash-Chained) &
 * Granular Deny-by-Default Express RBAC Middleware.
 */

import type { NextFunction, Request, Response } from 'express';
import {
  computeAuditLinkHash,
  verifyAuditHashChain,
  type ChainableAuditEntry,
} from '../crypto/engine.ts';
import { canPerformAction, type GovernanceRole } from './governance.ts';

export interface ImmutableAuditRecord extends ChainableAuditEntry {
  category: string;
  severity: 'info' | 'warning' | 'critical';
  details: string;
  prevHash: string;
  entryHash: string;
}

const GENESIS_HASH = '0'.repeat(64);

export class ImmutableAuditLedger {
  private readonly entries: ImmutableAuditRecord[] = [];
  private seq = 0;

  async append(input: {
    action: string;
    category: string;
    severity?: 'info' | 'warning' | 'critical';
    actorEmail: string;
    target: string;
    details: string;
    timestamp?: string;
  }): Promise<ImmutableAuditRecord> {
    this.seq += 1;
    const prevHash = this.entries.length
      ? this.entries[this.entries.length - 1].entryHash
      : GENESIS_HASH;

    const base = {
      id: `aud_${this.seq}`,
      action: input.action,
      actorEmail: input.actorEmail,
      target: input.target,
      timestamp: input.timestamp ?? new Date().toISOString(),
    };

    const entryHash = await computeAuditLinkHash(base, prevHash);
    const record: ImmutableAuditRecord = Object.freeze({
      ...base,
      category: input.category,
      severity: input.severity ?? 'info',
      details: input.details,
      prevHash,
      entryHash,
    });
    this.entries.push(record);
    return record;
  }

  exportEntries(): ImmutableAuditRecord[] {
    return this.entries.map((e) => ({ ...e }));
  }

  importEntries(records: ImmutableAuditRecord[]): void {
    this.entries.length = 0;
    let maxSeq = 0;
    for (const rec of records) {
      this.entries.push(Object.freeze({ ...rec }));
      const m = /^aud_(\d+)$/.exec(rec.id);
      if (m) maxSeq = Math.max(maxSeq, Number(m[1]));
    }
    this.seq = Math.max(maxSeq, this.entries.length);
  }

  getEntries(limit = 200): readonly ImmutableAuditRecord[] {
    return Object.freeze(this.entries.slice(-limit).map((e) => Object.freeze({ ...e })));
  }

  getHeadHash(): string {
    return this.entries.length ? this.entries[this.entries.length - 1].entryHash : GENESIS_HASH;
  }

  getCount(): number {
    return this.entries.length;
  }

  async verifyIntegrity() {
    return verifyAuditHashChain(this.entries);
  }
}

export function createRbacMiddleware(params: {
  requiredPermission: string;
  resolveRoles: (req: Request) => GovernanceRole[];
  auditLedger?: ImmutableAuditLedger;
}) {
  return async (req: Request, res: Response, next: NextFunction) => {
    const roles = params.resolveRoles(req);
    const allowed = canPerformAction(roles, params.requiredPermission);
    if (!allowed) {
      if (params.auditLedger) {
        await params.auditLedger.append({
          action: 'rbac.access_denied',
          category: 'rbac',
          severity: 'warning',
          actorEmail: req.get('x-keystone-actor') || 'anonymous',
          target: req.path,
          details: `Denied missing permission "${params.requiredPermission}".`,
        });
      }
      res.status(403).json({
        error: `Forbidden: missing required RBAC permission "${params.requiredPermission}".`,
      });
      return;
    }
    next();
  };
}
