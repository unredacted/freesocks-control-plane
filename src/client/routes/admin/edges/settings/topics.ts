import { ENTRY_IDS as E, sniKnobEntryId, type SettingEntry } from './fields';
import { groupLabel, type SettingsGroupId } from './groups';
import { knobsOf } from '../names/lib/sniKnobs';

export interface Topic {
  label: string;
  ids: string[];
}

// Sections follow the editor's write boundary. The links use the first field
// in each section, so copying one works like any existing ?field= link.
function section(label: string, ...ids: string[]): Topic {
  return { label, ids };
}

const sniIds = (group: Parameters<typeof knobsOf>[0]) =>
  knobsOf(group).map((k) => sniKnobEntryId(k.id));

const sections: Partial<Record<SettingsGroupId, Topic[]>> = {
  snis: [
    section('List checks', ...sniIds('lists')),
    section('Checks from inside countries', E.sniChecksInside),
    section('Country check limits', ...sniIds('checks')),
    section('Finding names', E.sniFinding),
    section('Search limits', ...sniIds('find')),
    section('Testing and routing', E.sniAutoTest, E.sniRouter),
  ],
  countries: [
    section('Censored countries', E.censored),
    section('Delivery by country', E.countryDelivery),
  ],
  delivery: [section('Freedom modes', E.freedom), section('Delivery by place', E.deliveryPlaces)],
  probes: [
    section(
      'Sources and credentials',
      'probe.sources.globalping',
      'probe.sources.checkhost',
      'probe.sources.ripeatlas',
      'probe.sources.internal',
      E.globalpingToken,
      E.ripeAtlasKey,
    ),
    section(
      'Coverage and budget',
      E.probeCountries,
      'probe.intervalMinutes',
      'probe.suspectedIntervalMinutes',
      'probe.perCountryLimit',
      'probe.agreementVantages',
      'probe.hourlyBudget',
      'probe.networks',
      'probe.ipv6',
      'probe.globalpingTestsPerHour',
    ),
  ],
  subscriptions: [
    section(
      'Subscription defaults',
      'render.namesPerEndpoint',
      'render.backupNames',
      'render.ipv6Mode',
      'render.preferDistinctProviders',
    ),
    section('Rules by app', E.clientRules),
  ],
  replacement: [
    section(
      'Replacement timing',
      'autoPublishStandby',
      'requireProviderHealth',
      'refreshMirrorsAfterFlip',
      'burnedDrainMinutes',
      'updateIntervalHours',
      'sniDrainMinutes',
      'maxConcurrentRotations',
    ),
    section(
      'Holds and pauses',
      'drainHold.enabled',
      'drainHold.maxDays',
      'drainHold.releaseAtKeys',
      'replacement.reblockHours',
      'replacement.freshBlockHours',
    ),
    section('Country budgets', 'audience.replacesPerDay', E.countryBudgets),
  ],
  trust: [
    section(
      'Access to trusted addresses',
      'trust.promoteAfterDays',
      'lanes.openReplacesPerDay',
      'lanes.openReplacesPerFleetDay',
    ),
    section(
      'Suspected accounts',
      'trust.strikesToSuspect',
      'trust.strikeDays',
      'trust.strikeSpacingHours',
      'trust.windowDays',
      'trust.firstWaveHours',
      'trust.maxFreshHolders',
      E.trustCounts,
    ),
  ],
  detection: [
    section(
      'Reports and load',
      'detect.windowMinutes',
      'detect.minReporters',
      'detect.minEdgeReporters',
      'detect.spikeFactor',
      'detect.loadDropPct',
      'detect.minLoadUsers',
      'detect.requireLoadCorroboration',
    ),
    section(
      'Evidence and thresholds',
      'detect.staleWeight',
      'detect.probeWeight',
      'detect.allowProbeOnlyAutoRotate',
      'detect.suspectAt',
      'detect.clearBelow',
      'detect.clearAfterEvals',
      'detect.minBaselineSamples',
    ),
    section(
      'Fleet limits and failed checks',
      'detect.fleetBreakerPct',
      'detect.fleetRotationsPerDay',
      'detect.sustainedChecks',
      'detect.sustainedNetworks',
      'detect.sustainedMinutes',
    ),
  ],
  'country-checks': [
    section(
      'Coverage and controls',
      E.runCost,
      'country.controlCountries',
      'country.minProbes',
      'country.minNetworks',
      'country.minControls',
    ),
    section(
      'Blocking and retests',
      'country.blockedRounds',
      'country.windowDays',
      'country.standbyRecheckHours',
      'country.preUseWaitMinutes',
      'country.minProvenForExclusive',
      'country.minWorking',
    ),
  ],
};

export function topicsFor(group: SettingsGroupId, entries: readonly SettingEntry[]): Topic[] {
  const ids = new Set(entries.filter((e) => e.group === group).map((e) => e.id));
  const topics = (sections[group] ?? [])
    .map((t) => ({
      ...t,
      ids: t.ids.filter((id) => ids.delete(id)),
    }))
    .filter((t) => t.ids.length);
  // Unsectioned groups and new catalog entries always have a reachable editor.
  if (ids.size) topics.push(section(topics.length ? 'Other settings' : groupLabel(group), ...ids));
  return topics;
}
