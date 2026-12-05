# Changelog 2.8

## Unreleased

### Fixed

- Fix `SecondaryNetworkAllocate` assigning more than one IPv4 or IPv6 address when multiple IPPools of the same address family are listed in secondary network CNI IPAM. ([#8673](https://github.com/antrea-io/antrea/pull/8673), [@Souravrajvi0])

### Changed

- Secondary network Antrea IPAM now matches primary Pod IPAM: at most one address per IP family, with additional pools of the same family used only as ordered fallbacks when earlier pools are exhausted. **Upgrade impact:** a `NetworkAttachmentDefinition` that lists multiple IPv4 (or IPv6) pools to obtain multiple addresses on one interface will receive only one address per family after upgrade when Pods are recreated. ([#8673](https://github.com/antrea-io/antrea/pull/8673), [@Souravrajvi0])