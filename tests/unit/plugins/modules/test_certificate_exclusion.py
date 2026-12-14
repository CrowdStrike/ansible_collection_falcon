# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy
import hashlib

import pytest
from ansible.module_utils.basic import missing_required_lib

from ansible_collections.crowdstrike.falcon.plugins.module_utils import exclusion_utils, falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import certificate_exclusion

# The values that record_certificate_exclusion() used for its throwaway exclusions.
PREFIX = "ansible-unit-fixture-cbe"
CRUD_NAME = PREFIX + "-crud-c"
RENAMED = PREFIX + "-crud-r"
GLOBAL_NAME = PREFIX + "-crud-g"
SAME_NAME = PREFIX + "-crud-s"
# The fake IDs that the Sanitizer gave them.
HG = "00000000000000000000000000000003"
CRUD_ID = "00000000000000000000000000000018"
HG2 = "00000000000000000000000000000019"
UPDATE_MISSING_ID = "00000000000000000000000000000020"
SAME_IDS = ["00000000000000000000000000000022", "00000000000000000000000000000023"]
# The ID that does not exist. A missing ID is in no get response.
MISSING_ID = "f" * 32
# A group ID with hex letters, as the API returns them: lower case.
NEW_GROUP = "abcdef1234567890abcdef1234567890"

ERROR_MSG = "An error occurred while managing the certificate exclusion: "
GET_CRUD = ("get_exclusions", {"ids": [CRUD_ID]})


def certificate(part, issuer=None, valid_from="2026-01-01T00:00:00Z", valid_to="2027-01-01T00:00:00Z"):
    """Return the fake certificate of the recorder for a part name."""
    digest = hashlib.sha1(part.encode("utf-8")).hexdigest()
    return {
        "issuer": issuer or "CN=%s-ca" % PREFIX,
        "subject": "CN=%s-%s" % (PREFIX, part),
        "serial": digest[:16],
        "thumbprint": digest,
        "valid_from": valid_from,
        "valid_to": valid_to,
    }


CERT_C = certificate("c")
CERT_CR = certificate("cr", issuer="CN=%s-ca2" % PREFIX, valid_from="2026-02-01T00:00:00Z",
                      valid_to="2027-02-01T00:00:00Z")
CERT_G = certificate("g")


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches the module with recorded responses."""

    def make(**responses):
        return falcon_api(
            exclusion_utils,
            {
                method: [
                    case if isinstance(case, (dict, Exception)) else fixture("certificate_exclusion/" + case)
                    for case in cases
                ]
                for method, cases in responses.items()
            },
        )

    return make


@pytest.fixture(autouse=True)
def clock(fake_clock):
    """The read retries sleep in falconpy_utils; a FakeClock makes them instant."""
    return fake_clock(falconpy_utils)


def search(name):
    """Return the search call of find_by_key: one page of an exact filter."""
    return ("query_certificates", {"filter": "name:'%s'" % name, "limit": 100})


def update_call(**fields):
    return ("update_exclusions", {"body": {"exclusions": [dict(id=CRUD_ID, **fields)]}})


def resource(fixture, case):
    return fixture("certificate_exclusion/" + case)["body"]["resources"][0]


def with_thumbprint(fixture, case, thumbprint, **cert_fields):
    """Return a recorded response of the CRUD exclusion as a get, with a thumbprint.

    The recorder drops the thumbprint (40 characters fail
    test_fixtures_clean.py), so this copies the response and puts it back,
    with the case or date form that the test needs. Each create or update
    response holds the whole object, as a get of the same ID returns it
    (crud_create and crud_get show this).
    """
    response = copy.deepcopy(fixture("certificate_exclusion/" + case))
    response["method"] = "get_exclusions"
    response["status_code"] = 200
    item = response["body"]["resources"][0]
    item["certificate"]["thumbprint"] = thumbprint
    item["certificate"].update(cert_fields)
    return response


def view(name=CRUD_NAME, host_groups=None, applied_globally=False, enabled=True, description="Fixture description",
         cert=None, thumbprint=True):
    cert = dict(cert or CERT_C)
    if not thumbprint:
        cert["thumbprint"] = None
    return {
        "name": name,
        "host_groups": [HG] if host_groups is None else host_groups,
        "applied_globally": applied_globally,
        "enabled": enabled,
        "description": description,
        "certificate": cert,
    }


# Create


def test_create_on_host_groups(api, fixture, run_module):
    service = api(query_certificates=["query_empty"], create_exclusions=["crud_create"])

    result = run_module(certificate_exclusion, {
        "name": CRUD_NAME, "certificate": CERT_C, "host_groups": [HG],
        "description": "Fixture description", "comment": "Fixture",
    })

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert result["certificate_exclusion"] == resource(fixture, "crud_create")
    assert "diff" not in result
    assert service.calls == [
        search(CRUD_NAME),
        ("create_exclusions", {"body": {"exclusions": [{
            "name": CRUD_NAME, "status": "enabled", "certificate": CERT_C, "description": "Fixture description",
            "host_groups": [HG], "comment": "Fixture",
        }]}}),
    ]


def test_create_global(api, fixture, run_module):
    service = api(query_certificates=["query_empty"], create_exclusions=["crud_create_global"])

    result = run_module(certificate_exclusion, {"name": GLOBAL_NAME, "certificate": CERT_G, "apply_globally": True})

    assert result["changed"] is True
    assert result["certificate_exclusion"] == resource(fixture, "crud_create_global")
    assert service.calls == [
        search(GLOBAL_NAME),
        ("create_exclusions", {"body": {"exclusions": [{
            "name": GLOBAL_NAME, "status": "enabled", "certificate": CERT_G, "applied_globally": True,
        }]}}),
    ]


def test_create_disabled_without_empty_description(api, run_module):
    service = api(query_certificates=["query_empty"], create_exclusions=["crud_create"])

    run_module(certificate_exclusion, {
        "name": CRUD_NAME, "certificate": CERT_C, "host_groups": [HG], "enabled": False, "description": "",
    })

    assert service.called("create_exclusions") == [{"body": {"exclusions": [{
        "name": CRUD_NAME, "status": "disabled", "certificate": CERT_C, "host_groups": [HG],
    }]}}]


def test_name_not_stripped(api, run_module):
    # The API keeps spaces in a name.
    service = api(query_certificates=["query_empty"], create_exclusions=["crud_create"])

    run_module(certificate_exclusion, {"name": " %s " % CRUD_NAME, "certificate": CERT_C, "host_groups": [HG]})

    assert service.calls[0] == search(" %s " % CRUD_NAME)
    assert service.called("create_exclusions")[0]["body"]["exclusions"][0]["name"] == " %s " % CRUD_NAME


def test_create_check_mode_diff(api, run_module):
    service = api(query_certificates=["query_empty"])

    result = run_module(certificate_exclusion, {
        "name": CRUD_NAME, "certificate": CERT_C, "host_groups": [HG], "enabled": False, "_ansible_diff": True,
    }, check_mode=True)

    assert result["changed"] is True
    assert result["diff"] == {"before": {}, "after": view(enabled=False, description="")}
    assert service.calls == [search(CRUD_NAME)]


def test_create_global_check_mode_diff(api, run_module):
    service = api(query_certificates=["query_empty"])

    result = run_module(certificate_exclusion, {
        "name": GLOBAL_NAME, "certificate": CERT_G, "apply_globally": True, "_ansible_diff": True,
    }, check_mode=True)

    assert result["changed"] is True
    assert result["diff"]["after"] == view(
        name=GLOBAL_NAME, host_groups=[], applied_globally=True, description="", cert=CERT_G,
    )
    assert service.calls == [search(GLOBAL_NAME)]


def test_create_missing_certificate_fails(api, run_module):
    service = api(query_certificates=["query_empty"])

    result = run_module(certificate_exclusion, {"name": CRUD_NAME, "host_groups": [HG]})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "Creating a certificate exclusion needs these parameters: certificate"
    assert service.calls == [search(CRUD_NAME)]


def test_create_needs_groups_or_global(api, run_module):
    service = api(query_certificates=["query_empty"])

    result = run_module(certificate_exclusion, {"name": CRUD_NAME, "certificate": CERT_C})

    assert result["failed"] is True
    assert result["msg"] == "Creating a certificate exclusion needs 'host_groups' or 'apply_globally: true'"
    assert service.calls == [search(CRUD_NAME)]


@pytest.mark.parametrize(
    "case, cert, groups, msg",
    [
        ("crud_create_missing_group", certificate("m"), [MISSING_ID], "host_groups: one or more host_groups not found."),
        # The module refuses this thumbprint itself; the fixture stands in for a 400 on
        # create, to test changed: true after a write error.
        ("crud_create_bad_thumbprint", certificate("p"), [HG], "thumbprint: invalid SHA1 value: abc123"),
    ],
)
def test_create_error_fails_changed(api, run_module, case, cert, groups, msg):
    service = api(query_certificates=["query_empty"], create_exclusions=[case])

    result = run_module(certificate_exclusion, {"name": CRUD_NAME, "certificate": cert, "host_groups": groups})

    assert result["failed"] is True
    assert result["msg"] == msg
    assert result["changed"] is True
    assert [m for m, dummy in service.calls] == ["query_certificates", "create_exclusions"]


# Find and idempotence


def test_same_values_no_write(api, fixture, run_module):
    service = api(
        query_certificates=["crud_query_by_name"],
        get_exclusions=[with_thumbprint(fixture, "crud_get", CERT_C["thumbprint"])],
    )

    result = run_module(certificate_exclusion, {
        "name": CRUD_NAME, "certificate": CERT_C, "host_groups": [HG], "enabled": True,
        "description": "Fixture description", "apply_globally": False, "_ansible_diff": True,
    })

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert "diff" not in result
    assert service.calls == [search(CRUD_NAME), GET_CRUD]


def test_thumbprint_case_and_fraction_no_change(api, fixture, run_module):
    """The API stores the thumbprint case that was sent, and drops trailing zeros of a fraction."""
    current = with_thumbprint(
        fixture, "crud_get", CERT_C["thumbprint"].upper(), valid_from="2026-01-01T00:00:00.5Z",
    )
    service = api(get_exclusions=[current])

    result = run_module(certificate_exclusion, {
        "certificate_exclusion_id": CRUD_ID,
        "certificate": dict(CERT_C, valid_from="2026-01-01T00:00:00.500Z"),
    })

    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_same_name_twice_fails(api, run_module):
    service = api(query_certificates=["crud_query_by_name_same"], get_exclusions=["crud_get_name_same"])

    result = run_module(certificate_exclusion, {"name": SAME_NAME, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == (
        "More than one certificate exclusion has the name %s; use certificate_exclusion_id" % SAME_NAME
    )
    assert result["changed"] is False
    assert service.calls == [search(SAME_NAME), ("get_exclusions", {"ids": SAME_IDS})]


def test_present_missing_id_fails(api, run_module):
    service = api(get_exclusions=["get_missing"])

    result = run_module(certificate_exclusion, {"certificate_exclusion_id": MISSING_ID, "description": "x"})

    assert result["failed"] is True
    assert result["changed"] is False
    assert result["msg"] == "Certificate exclusion not found: %s" % MISSING_ID
    assert service.calls == [("get_exclusions", {"ids": [MISSING_ID]})]


def test_absent_missing_id_no_change(api, run_module):
    service = api(get_exclusions=["get_missing"])

    result = run_module(certificate_exclusion, {"certificate_exclusion_id": " %s " % MISSING_ID.upper(),
                                                "state": "absent"})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert service.calls == [("get_exclusions", {"ids": [MISSING_ID]})]


# Update


@pytest.mark.parametrize(
    "current, args, sent, case",
    [
        ("crud_get", {"description": "Updated description"}, {"description": "Updated description"},
         "crud_update_description"),
        ("crud_update_description", {"description": ""}, {"description": ""}, "crud_update_description_clear"),
        ("crud_update_description_clear", {"enabled": False}, {"status": "disabled"}, "crud_update_status"),
        ("crud_update_status", {"name": RENAMED, "comment": "Fixture rename"},
         {"name": RENAMED, "comment": "Fixture rename"}, "crud_update_name"),
        ("crud_update_name", {"certificate": CERT_CR}, {"certificate": CERT_CR}, "crud_update_certificate"),
    ],
    ids=["description", "description-clear", "status", "name", "certificate"],
)
def test_update_one_field(api, fixture, run_module, current, args, sent, case):
    current_response = copy.deepcopy(fixture("certificate_exclusion/" + current))
    current_response["method"] = "get_exclusions"
    current_response["status_code"] = 200
    service = api(get_exclusions=[current_response], update_exclusions=[case])

    result = run_module(certificate_exclusion, dict(args, certificate_exclusion_id=CRUD_ID))

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert result["certificate_exclusion"] == resource(fixture, case)
    assert service.calls == [GET_CRUD, update_call(**sent)]


def test_update_certificate_with_other_thumbprint_case_sends_all_six(api, fixture, run_module):
    current = with_thumbprint(fixture, "crud_get", CERT_C["thumbprint"])
    service = api(get_exclusions=[current], update_exclusions=["crud_update_certificate"])

    wanted = dict(CERT_C, serial="0123456789abcdef", thumbprint=CERT_C["thumbprint"].upper())
    run_module(certificate_exclusion, {"certificate_exclusion_id": CRUD_ID, "certificate": wanted})

    assert service.calls == [GET_CRUD, update_call(certificate=wanted)]


def test_update_groups_add(api, fixture, run_module):
    service = api(get_exclusions=["crud_get"], update_exclusions=["crud_update_groups"])

    result = run_module(certificate_exclusion, {"certificate_exclusion_id": CRUD_ID, "host_groups": [HG2]})

    assert result["changed"] is True
    assert service.calls == [GET_CRUD, update_call(host_groups=[HG, HG2], applied_globally=False)]


def test_update_groups_purge(api, fixture, run_module):
    current = copy.deepcopy(fixture("certificate_exclusion/crud_update_groups"))
    current["method"] = "get_exclusions"
    service = api(get_exclusions=[current], update_exclusions=["crud_update_groups_purge"])

    result = run_module(certificate_exclusion, {
        "certificate_exclusion_id": CRUD_ID, "host_groups": [HG2], "purge_host_groups": True,
    })

    assert result["changed"] is True
    assert service.calls == [GET_CRUD, update_call(host_groups=[HG2], applied_globally=False)]


def test_update_to_global(api, fixture, run_module):
    service = api(get_exclusions=["crud_get"], update_exclusions=["crud_update_global"])

    result = run_module(certificate_exclusion, {"certificate_exclusion_id": CRUD_ID, "apply_globally": True})

    assert result["changed"] is True
    assert result["certificate_exclusion"]["applied_globally"] is True
    assert service.calls == [GET_CRUD, update_call(applied_globally=True, host_groups=[])]


def test_global_already_no_change(api, fixture, run_module):
    current = copy.deepcopy(fixture("certificate_exclusion/crud_update_global"))
    current["method"] = "get_exclusions"
    service = api(get_exclusions=[current])

    result = run_module(certificate_exclusion, {"certificate_exclusion_id": CRUD_ID, "apply_globally": True})

    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def mixed_global(fixture):
    """Return the recorded global exclusion with a host group put back.

    The API keeps the host groups after an update that sends only
    applied_globally: true (for example from another tool), so the exclusion
    is global and still has groups. The recorder makes a clean global.
    """
    current = copy.deepcopy(fixture("certificate_exclusion/crud_update_global"))
    current["method"] = "get_exclusions"
    current["body"]["resources"][0]["host_groups"] = [HG]
    return current


def test_global_with_groups_clears_groups(api, fixture, run_module):
    service = api(get_exclusions=[mixed_global(fixture)], update_exclusions=["crud_update_global"])

    result = run_module(certificate_exclusion, {"certificate_exclusion_id": CRUD_ID, "apply_globally": True})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert result["certificate_exclusion"] == resource(fixture, "crud_update_global")
    assert service.calls == [GET_CRUD, update_call(applied_globally=True, host_groups=[])]


def test_global_with_groups_check_mode_diff(api, fixture, run_module):
    service = api(get_exclusions=[mixed_global(fixture)])

    result = run_module(certificate_exclusion, {
        "certificate_exclusion_id": CRUD_ID, "apply_globally": True, "_ansible_diff": True,
    }, check_mode=True)

    stored = dict(name=RENAMED, applied_globally=True, enabled=False, description="", cert=CERT_CR, thumbprint=False)
    assert result["changed"] is True
    assert result["diff"] == {"before": view(host_groups=[HG], **stored), "after": view(host_groups=[], **stored)}
    assert service.calls == [GET_CRUD]


def test_update_from_global(api, fixture, run_module):
    current = copy.deepcopy(fixture("certificate_exclusion/crud_update_global"))
    current["method"] = "get_exclusions"
    service = api(get_exclusions=[current], update_exclusions=["crud_update_from_global"])

    result = run_module(certificate_exclusion, {
        "certificate_exclusion_id": CRUD_ID, "apply_globally": False, "host_groups": [HG], "purge_host_groups": True,
        "_ansible_diff": True,
    })

    assert result["changed"] is True
    assert result["diff"]["before"]["applied_globally"] is True
    assert result["diff"]["after"]["applied_globally"] is False
    assert result["diff"]["after"]["host_groups"] == [HG]
    assert service.calls == [GET_CRUD, update_call(host_groups=[HG], applied_globally=False)]


def test_update_description_does_not_send_status(api, run_module):
    # enabled has no default on update: an unset value is no change.
    service = api(get_exclusions=["crud_get"], update_exclusions=["crud_update_description"])

    run_module(certificate_exclusion, {"certificate_exclusion_id": CRUD_ID, "description": "Updated description"})

    assert service.called("update_exclusions") == [
        {"body": {"exclusions": [{"id": CRUD_ID, "description": "Updated description"}]}}
    ]


def test_update_check_mode_diff(api, fixture, run_module):
    service = api(get_exclusions=["crud_get"])

    result = run_module(certificate_exclusion, {
        "certificate_exclusion_id": CRUD_ID, "enabled": False, "description": "", "certificate": CERT_CR,
        "_ansible_diff": True,
    }, check_mode=True)

    assert result["changed"] is True
    assert result["certificate_exclusion"] == resource(fixture, "crud_get")
    assert result["diff"] == {
        "before": view(thumbprint=False),
        "after": view(enabled=False, description="", cert=CERT_CR),
    }
    assert service.calls == [GET_CRUD]


def test_update_check_mode_diff_shows_stored_dates(api, run_module):
    """The API drops the trailing zeros of a fraction and keeps the offset."""
    service = api(get_exclusions=["crud_get"])
    wanted = dict(CERT_C, valid_from="2026-01-01T00:00:00.500Z", valid_to="2027-01-01T00:00:00.000-06:00")

    result = run_module(certificate_exclusion, {
        "certificate_exclusion_id": CRUD_ID, "certificate": wanted, "_ansible_diff": True,
    }, check_mode=True)

    assert result["changed"] is True
    assert result["diff"] == {
        "before": view(thumbprint=False),
        "after": view(cert=dict(CERT_C, valid_from="2026-01-01T00:00:00.5Z", valid_to="2027-01-01T00:00:00-06:00")),
    }
    assert service.calls == [GET_CRUD]


def test_update_global_check_mode_diff(api, run_module):
    service = api(get_exclusions=["crud_get"])

    result = run_module(certificate_exclusion, {
        "certificate_exclusion_id": CRUD_ID, "apply_globally": True, "_ansible_diff": True,
    }, check_mode=True)

    assert result["diff"] == {
        "before": view(thumbprint=False),
        "after": view(host_groups=[], applied_globally=True, thumbprint=False),
    }
    assert service.calls == [GET_CRUD]


def test_no_diff_without_diff_mode(api, run_module):
    api(get_exclusions=["crud_get"], update_exclusions=["crud_update_status"])

    result = run_module(certificate_exclusion, {"certificate_exclusion_id": CRUD_ID, "enabled": False})

    assert result["changed"] is True
    assert "diff" not in result


def test_update_missing_fails_changed(api, fixture, run_module):
    # The exclusion is deleted between the get and the update.
    service = api(get_exclusions=["crud_get"], update_exclusions=["crud_update_missing"])

    result = run_module(certificate_exclusion, {"certificate_exclusion_id": CRUD_ID, "description": "Missing"})

    assert result["failed"] is True
    assert result["msg"] == "could not find cert based exclusion with id: %s" % UPDATE_MISSING_ID
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, update_call(description="Missing")]


def test_update_stale_group_fails_changed(api, fixture, run_module):
    """A deleted host group stays in the exclusion; sending its ID back gives 404."""
    current = copy.deepcopy(fixture("certificate_exclusion/crud_update_groups"))
    current["method"] = "get_exclusions"
    service = api(get_exclusions=[current], update_exclusions=["crud_update_stale_group"])

    # Adding a group without purge sends the current (stale) group IDs back.
    result = run_module(certificate_exclusion, {"certificate_exclusion_id": CRUD_ID, "host_groups": [NEW_GROUP]})

    assert result["failed"] is True
    assert result["msg"] == "host_groups: one or more host_groups not found."
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, update_call(host_groups=[HG, HG2, NEW_GROUP], applied_globally=False)]


def test_write_exception_reports_changed(api, run_module):
    service = api(get_exclusions=["crud_get"], update_exclusions=[Exception("timed out")])

    result = run_module(certificate_exclusion, {"certificate_exclusion_id": CRUD_ID, "description": "x"})

    assert result["msg"] == ERROR_MSG + "timed out"
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, update_call(description="x")]


# Delete


def test_absent_by_name_with_comment(api, run_module):
    service = api(query_certificates=["crud_query_by_name"], get_exclusions=["crud_get"],
                  delete_exclusions=["crud_delete"])

    result = run_module(certificate_exclusion, {"name": CRUD_NAME, "state": "absent", "comment": "Fixture delete"})

    assert result["changed"] is True
    assert service.calls == [
        search(CRUD_NAME), GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID], "comment": "Fixture delete"}),
    ]


def test_deleted_before_delete_is_no_change(api, run_module):
    # crud_delete_missing: 404 with the ID in brackets.
    service = api(get_exclusions=["crud_get"], delete_exclusions=["crud_delete_missing"])

    result = run_module(certificate_exclusion, {"certificate_exclusion_id": CRUD_ID, "state": "absent",
                                                "_ansible_diff": True})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert "diff" not in result
    assert service.calls == [GET_CRUD, ("delete_exclusions", {"ids": [CRUD_ID]})]


def test_absent_check_mode(api, run_module):
    service = api(get_exclusions=["crud_get"])

    result = run_module(certificate_exclusion, {"certificate_exclusion_id": CRUD_ID, "state": "absent",
                                                "_ansible_diff": True}, check_mode=True)

    assert result["changed"] is True
    assert result["diff"] == {"before": view(thumbprint=False), "after": {}}
    assert service.calls == [GET_CRUD]


def test_absent_ignores_certificate_values(api, run_module):
    service = api(get_exclusions=["get_missing"])

    result = run_module(certificate_exclusion, {
        "certificate_exclusion_id": MISSING_ID, "state": "absent", "certificate": dict(CERT_C, thumbprint="x"),
    })

    assert not result.get("failed"), result.get("msg")
    assert service.calls == [("get_exclusions", {"ids": [MISSING_ID]})]


# Arguments


DATE_MSG = (
    "Parameter 'certificate.%s' must be an ISO 8601 date and time with a time zone, for example 2026-01-01T00:00:00Z"
)
THUMB_MSG = "Parameter 'certificate.thumbprint' must be a SHA1 thumbprint of 40 hexadecimal characters"


@pytest.mark.parametrize(
    "args, msg",
    [
        ({"name": " "}, "Parameter 'name' must not be empty"),
        ({"certificate_exclusion_id": " "}, "Parameter 'certificate_exclusion_id' must not be empty"),
        ({"state": "absent"}, "one of the following is required: name, certificate_exclusion_id"),
        ({"name": CRUD_NAME, "certificate": {"issuer": "x"}},
         "missing required arguments: serial, subject, thumbprint, valid_from, valid_to found in certificate"),
        ({"name": CRUD_NAME, "certificate": dict(CERT_C, subject=" ", serial="")},
         "Parameter 'certificate' must not have empty values: subject, serial"),
        ({"name": CRUD_NAME, "certificate": dict(CERT_C, thumbprint="abc123")}, THUMB_MSG),
        ({"name": CRUD_NAME, "certificate": dict(CERT_C, thumbprint=CERT_C["thumbprint"][:-1] + "g")}, THUMB_MSG),
        ({"name": CRUD_NAME, "certificate": dict(CERT_C, thumbprint=CERT_C["thumbprint"] + "0")}, THUMB_MSG),
        ({"name": CRUD_NAME, "certificate": dict(CERT_C, valid_from="2026-01-01T00:00:00")}, DATE_MSG % "valid_from"),
        ({"name": CRUD_NAME, "certificate": dict(CERT_C, valid_to="next year")}, DATE_MSG % "valid_to"),
        ({"name": CRUD_NAME, "host_groups": [HG, " ALL "]},
         "Parameter 'host_groups' must not contain 'all'; use apply_globally to apply the exclusion to all hosts"),
        ({"name": CRUD_NAME, "host_groups": [HG], "apply_globally": True},
         "Parameters 'apply_globally: true' and 'host_groups' are mutually exclusive"),
        ({"name": CRUD_NAME, "host_groups": []}, exclusion_utils.EMPTY_GROUPS_MSG),
    ],
    ids=["blank-name", "blank-id", "no-identity", "missing-cert-fields", "empty-cert-values", "thumb-short",
         "thumb-not-hex", "thumb-long", "date-no-tz", "date-unparseable", "all-group", "global-and-groups",
         "empty-groups"],
)
def test_invalid_arguments(api, run_module, args, msg):
    service = api()

    result = run_module(certificate_exclusion, args)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert service.calls == []


def test_missing_falconpy_fails(api, run_module, monkeypatch):
    monkeypatch.setattr(certificate_exclusion, "HAS_FALCONPY", False)
    monkeypatch.setattr(certificate_exclusion, "FALCONPY_IMPORT_ERROR", "ImportError: falconpy")
    service = api()

    result = run_module(certificate_exclusion, {"name": CRUD_NAME})

    assert result["failed"] is True
    assert result["msg"] == missing_required_lib("falconpy")
    assert service.calls == []
