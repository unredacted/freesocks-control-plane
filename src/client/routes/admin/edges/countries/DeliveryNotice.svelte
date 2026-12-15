<script lang="ts">
  import Link from '@client/components/Link.svelte';
  import { edgeConfigQuery } from '@client/lib/edgesApi';
  import type { CountryViewSwitches } from '@shared/contracts/edges';
  import { edgesPaths } from '../lib/routes';
  import { countrySection } from './countryLinks';

  let {
    switches,
    published,
    listed = true,
    country = null,
  }: {
    switches: CountryViewSwitches;
    published: boolean;
    listed?: boolean;
    /** On one country's page: delivery that is on links to where its members are sent. */
    country?: string | null;
  } = $props();
  // The country sample folds the default app rule into the global switch.
  const config = edgeConfigQuery();
  const message = $derived.by(() => {
    const render = config.data?.config.render;
    if (!switches.render) {
      if (render?.enabled === false)
        return {
          title: 'No fronted addresses delivered',
          body: 'Fronted addresses are off in subscriptions. Direct connections are separate.',
          href: edgesPaths.settings({ field: 'render.enabled' }),
        };
      return {
        title: 'No fronted addresses in the sample',
        body:
          render?.clients.other?.enabled === false
            ? 'Delivery is off for the default app. Other apps have their own rules.'
            : 'Check the subscription switch and the default app rule.',
        href: edgesPaths.settings({ group: 'subscriptions', field: 'render.clients.other' }),
      };
    }
    if (!published)
      return {
        title: 'No published addresses',
        body: 'There are no fronted addresses to include in subscriptions.',
        href: edgesPaths.overview(),
        action: 'Review nodes',
      };
    if (!listed)
      return {
        title: 'Country ordering does not apply',
        body: 'Members here use the general address pool.',
        href: edgesPaths.settings({ group: 'countries' }),
      };
    if (!switches.steering || !switches.countryChecks)
      return {
        title: 'Delivery by country is inactive',
        body:
          (!switches.steering ? 'Country ordering is off.' : 'Country checks are off.') +
          ' Members may receive blocked addresses.',
        href: !switches.steering
          ? edgesPaths.settings({ group: 'countries' })
          : edgesPaths.settings({ field: 'country.enabled' }),
      };
    return country
      ? {
          title: 'Delivery by country is on',
          body: 'The app and key determine which published addresses a member receives.',
          href: countrySection(country, 'preferences', false),
          action: 'Where members here go',
          active: true,
        }
      : {
          title: 'Delivery by country is on',
          body: 'The app and key determine which published addresses a member receives.',
          href: edgesPaths.settings({ group: 'countries' }),
          action: 'Delivery settings',
          active: true,
        };
  });
</script>

<section
  aria-label="Member delivery"
  class={`mb-5 flex flex-wrap items-center justify-between gap-x-4 rounded-xl border px-4 py-3 text-sm ${message.active ? 'bg-card' : 'border-warning/40 bg-warning-soft'}`}
>
  <div class="min-w-0">
    <h2 class="text-base font-semibold">{message.title}</h2>
    <p class="mt-1">{message.body}</p>
  </div>
  <Link
    href={message.href}
    class="text-primary inline-flex min-h-11 items-center font-semibold hover:underline max-sm:-mb-2"
  >
    {message.action ?? 'Review delivery'} →
  </Link>
</section>
