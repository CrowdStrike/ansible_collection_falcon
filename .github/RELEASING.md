# Releasing

1. Set the new version in `galaxy.yml`, `plugins/module_utils/version.py` and `extensions/eda/plugins/event_source/eventstream.py`, and generate the changelog. Check the versions with `python3 tests/check_versions.py`.
2. Merge the release pull request, then publish a GitHub release with the version as its tag, for example `4.16.0`.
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
