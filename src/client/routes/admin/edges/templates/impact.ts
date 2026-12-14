import type { EdgeProviderAccountAdmin, EdgeTemplateAdmin } from '@shared/contracts/edges';
import { effectiveTemplate } from './params';

type Choice = Pick<
  EdgeTemplateAdmin,
  'id' | 'provider' | 'accountId' | 'isDefault' | 'createdAt' | 'paramsHash' | 'name'
>;
type Account = Pick<EdgeProviderAccountAdmin, 'id' | 'name' | 'provider' | 'defaultTemplateId'> & {
  locations?: readonly Pick<
    EdgeProviderAccountAdmin['locations'][number],
    'label' | 'defaultTemplateId' | 'qualified' | 'qualifiedTemplateHash'
  >[];
};

/**
 * Preview only. The server compares the final parameters (including regional
 * values) and revokes trust. A parameter edit also invalidates evidence for
 * the old hash, even at locations now using another template.
 */
export function templateImpact(
  accounts: readonly Account[],
  templates: readonly Choice[],
  template: Choice | null,
  draft?: {
    provider: Choice['provider'];
    accountId: string | null;
    isDefault: boolean;
    paramsChanged: boolean;
  },
) {
  const users: string[] = [];
  const retest: string[] = [];
  const places: string[] = [];
  const provider = template?.provider ?? draft?.provider;
  const siblings = templates.filter((t) => t.provider === provider);
  const after = draft
    ? [
        ...siblings
          .filter((t) => t.id !== template?.id)
          .map((t) =>
            draft.isDefault && t.accountId === draft.accountId ? { ...t, isDefault: false } : t,
          ),
        {
          id: template?.id ?? 'new',
          name: template?.name ?? '',
          paramsHash: template?.paramsHash ?? '',
          createdAt: template?.createdAt ?? '9999',
          ...draft,
        },
      ]
    : siblings;
  for (const a of accounts) {
    if (a.provider !== provider) continue;
    const current = effectiveTemplate(siblings, a);
    const next = effectiveTemplate(after, a);
    let used = !!template && current?.id === template.id;
    for (const l of a.locations ?? []) {
      const chosen = l.defaultTemplateId ?? current?.id;
      const label = `${a.name} · ${l.label}`;
      const uses = !!template && chosen === template.id;
      if (uses) {
        places.push(label);
        used = true;
      }
      if (!l.qualified) continue;
      const previousProof = !!template && l.qualifiedTemplateHash === template.paramsHash;
      const edited = (!draft || draft.paramsChanged) && (uses || previousProof);
      const switched = !l.defaultTemplateId && current?.id !== next?.id;
      if (edited || switched) retest.push(label);
    }
    if (used) users.push(a.name);
  }
  return { users, places, retest };
}
