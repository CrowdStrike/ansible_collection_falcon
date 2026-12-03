# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from ansible_collections.crowdstrike.falcon.plugins.modules import sensor_download_info

ROUTE = "override:GET /sensors/combined/installers/v2"


def test_reads_every_page(falcon_api, fixture, monkeypatch, run_module):
    # The recorded pages have 2 installers each.
    monkeypatch.setattr(sensor_download_info, "MAX_LIMIT", 2)
    service = falcon_api(sensor_download_info, {ROUTE: [
        fixture("sensor_download/installers_linux"),
        fixture("sensor_download/installers_linux_page2"),
        fixture("sensor_download/installers_linux_last"),
    ]})

    result = run_module(sensor_download_info, {"filter": "platform:'linux'", "sort": "version|desc"})

    assert result["changed"] is False
    # The last recorded page is empty, so the loop stops at the third call.
    assert [i["name"] for i in result["installers"]] == [
        "falcon-sensor_8.13.0-19705_arm64.deb",
        "falcon-sensor_8.13.0-19705_amd64.deb",
        "falcon-sensor_8.13.0-19705_s390x.deb",
        "falcon-sensor_8.12.0-19609_amd64.deb",
    ]
    assert service.called(ROUTE) == [
        {"parameters": {"filter": "platform:'linux'", "sort": "version|desc", "limit": 2, "offset": offset}}
        for offset in (0, 2, 4)
    ]


def test_stops_when_the_count_reaches_the_total(falcon_api, fixture, monkeypatch, run_module):
    # A page size equal to the total gives one call.
    monkeypatch.setattr(sensor_download_info, "MAX_LIMIT", 2)
    page = fixture("sensor_download/installers_linux")
    page["body"]["meta"]["pagination"]["total"] = 2
    service = falcon_api(sensor_download_info, {ROUTE: [page]})

    result = run_module(sensor_download_info, {})

    assert len(result["installers"]) == 2
    # Options that are not set are not sent.
    assert service.called(ROUTE) == [{"parameters": {"limit": 2, "offset": 0}}]


def test_default_page_size_is_the_api_maximum(falcon_api, fixture, run_module):
    page = fixture("sensor_download/installers_linux")
    page["body"]["meta"]["pagination"]["total"] = 2
    service = falcon_api(sensor_download_info, {ROUTE: [page]})

    run_module(sensor_download_info, {})

    assert service.called(ROUTE)[0]["parameters"]["limit"] == 500


def test_api_error_fails_with_message(falcon_api, fixture, run_module):
    falcon_api(sensor_download_info, {ROUTE: [fixture("sensor_download/installers_bad_filter")]})

    result = run_module(sensor_download_info, {"filter": "platform:'"})

    assert result["failed"] is True
    assert result["msg"].startswith("Failed to parse filter expression.")
