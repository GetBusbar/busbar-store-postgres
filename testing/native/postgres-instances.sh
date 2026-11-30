# SPDX-License-Identifier: Apache-2.0
# Sourced by postgres-init.sh and postgres-verify.sh: the instances the store suite of testing/conformance/cases.toml
# opens (busbar-plugin-test suites/store.rs: store-<case>; store-check is checked, never opened, so it dials nothing).
# Every case must open an empty dataset, so each instance has its own database, named as the instance (the case's
# url is .../{instance}), and each has its own socket target in cases.toml.
instances='store-info store-8.1 store-8.2 store-8.2b store-8.2c store-8.3 store-8.4 store-c13 store-c20 store-atomic'
