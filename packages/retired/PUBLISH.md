# Publishing the retired npm names (CA-D-003, CA-D-004)

Two npm names Trooth published before the trooth package existed are retired: `@trooth/verifier` and `trooth-preflight`. The versions here only replace their READMEs and descriptions (the trooth-preflight code is unchanged from 1.1.0), and each is then marked deprecated so npm shows the notice on install. tests/retired-packages.test.mjs holds the contents.

The founder runs these, signed in to npm as the owner of both names, with two-step sign-in, after GitHub Support answers ticket 5068217 and this branch is merged:

1. `cd packages/retired/trooth-verifier && npm publish --access public`
2. `npm deprecate @trooth/verifier "Retired. Use the trooth package: npx trooth verify. See https://trooth.co/docs/cli"`
3. `cd ../trooth-preflight && npm publish --access public`
4. `npm deprecate trooth-preflight "Retired. Use the trooth package: npx trooth lint. See https://trooth.co/docs/cli"`
5. Check: `npm view @trooth/verifier version deprecated` shows 0.0.2 and the notice; `npm view trooth-preflight version deprecated` shows 1.1.1 and the notice.

A publish cannot be undone; a mistake is fixed by a new patch version.

The Python package trooth-verify 0.4.1 (CA-D-005) is published by the existing workflow when the tag python-v0.4.1 is pushed on main; its version string already reads 0.4.1.
