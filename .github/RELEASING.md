# Releasing

1. Each push to `main` updates the release pull request (`chore: release <version>`). It works out the version from the changelog fragments (major for breaking or major changes, minor for minor changes, deprecations or a new plugin, patch for the rest), sets it, and generates the changelog. To update it by hand: `gh workflow run release-pr.yml`.
2. On the release pull request, approve the CI run (Actions shows it as waiting for approval). When `ci-gate` passes, merge it, then publish a GitHub release with the version as its tag.
3. The Release artifact workflow attaches `crowdstrike-falcon-<version>.tar.gz` and its `.sha256` file to the release. To run it again: `gh workflow run release-artifact.yml --ref <version>`.
4. Download and verify the tarball:

   ```shell
   gh release download <version> --pattern 'crowdstrike-falcon-*'
   sha256sum -c crowdstrike-falcon-<version>.tar.gz.sha256
   gh attestation verify crowdstrike-falcon-<version>.tar.gz --repo CrowdStrike/ansible_collection_falcon
   ```

5. Publish the downloaded tarball to Ansible Galaxy and Automation Hub. Put the servers in `ansible.cfg` and the tokens in `ANSIBLE_GALAXY_SERVER_<ID>_TOKEN`:

   ```shell
   ansible-galaxy collection publish crowdstrike-falcon-<version>.tar.gz --server release_galaxy
   ansible-galaxy collection publish crowdstrike-falcon-<version>.tar.gz --server automation_hub
   ```

To prepare a release by hand, run `python3 tests/release_version.py set <version>` and `antsibull-changelog release`.
