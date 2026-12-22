# Tool images the workflows and scripts run with `docker run`. Never built.
#
# Dependabot does not read a `docker run` ref in a workflow or a script, so a
# tool pinned there only moves when someone remembers it (actionlint sat on
# 1.7.7 for a year). Here each one is a FROM line Dependabot keeps current
# (.github/dependabot.yml, `/docker/ci-tools`), and its users read the ref from
# this file the way ci.yml's caddyfile job reads web.Dockerfile:
#
#   grep -oE '^FROM <name>:[^ ]+@sha256:[0-9a-f]{64}' docker/ci-tools/Dockerfile | cut -d' ' -f2
#
# One digest-pinned `FROM <name>:<tag>@sha256:<digest> AS <stage>` line each.

# ci.yml `actionlint`.
FROM rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667 AS actionlint

# image-scan.yml. The vulnerability database is fetched fresh on every run.
FROM anchore/grype:v0.124.0@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77 AS grype

# scripts/compat/desktop-vm.sh.
FROM tianon/qemu:11.1.3-native-trixie@sha256:e0055a496426a3e1b881c6a7b1088fa27e7afcf80a6b23d19690c69c5159b9ba AS qemu

# client-compatibility.yml `legacy-panel`: the provider contract against a 2.x
# panel. It must stay on 2.x (Dependabot ignores majors for it); 3.x is
# docker-compose.remnawave-test.yml's job.
FROM remnawave/backend:2.8.1@sha256:361f9bb0b183d4fcefea2f1f7163db490e2aa1ec3b4bdde016a9ab9229ce956b AS remnawave-2x
