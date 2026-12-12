import { edgesPaths } from '../../edges/lib/routes';
import { serversPaths } from './routes';

export function backendAuditHref(uuid: string, instance: { id: string; slug: string }) {
  return (
    '/admin/audit?' +
    new URLSearchParams({
      targetType: 'backend_server',
      targetId: instance.id,
      node: uuid,
      backend: instance.slug,
    })
  );
}

export function accountAuditHref(id: string) {
  return (
    '/admin/audit?' + new URLSearchParams({ targetType: 'edge_provider_account', targetId: id })
  );
}

// Only reconstruct known destinations. Neither arbitrary return URLs nor
// one-shot dialog parameters belong in a link back from the audit log.
export function serverAuditContext(params: URLSearchParams) {
  const type = params.get('targetType');
  const id = params.get('targetId');
  if (!id || id === '.' || id === '..') return null;
  if (type === 'edge_provider_account') {
    return {
      target: { type, id },
      label: 'This provider account',
      back: { href: edgesPaths.provider(id), label: 'Back to provider account' },
    };
  }
  if (type !== 'backend_server') return null;
  const node = params.get('node');
  const backend = params.get('backend');
  return {
    target: { type, id },
    label: 'This backend',
    back:
      node && node !== '.' && node !== '..' && backend
        ? {
            href: serversPaths.node(node, { backend }) + '&tab=activity',
            label: 'Back to node activity',
          }
        : { href: serversPaths.backends(), label: 'Back to backends' },
  };
}
