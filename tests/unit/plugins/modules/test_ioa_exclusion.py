# -*- coding: utf-8 -*-

# Copyright: (c) 2026, CrowdStrike Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import copy

import pytest
from ansible.module_utils.basic import missing_required_lib

from ansible_collections.crowdstrike.falcon.plugins.module_utils import exclusion_utils, falconpy_utils
from ansible_collections.crowdstrike.falcon.plugins.modules import ioa_exclusion

# The values that record_ioa_exclusion() used for its throwaway exclusions.
PREFIX = "ansible-unit-fixture-ioae"
CRUD_NAME = PREFIX + "-crud-c"
RENAMED = PREFIX + "-crud-r"
GLOBAL_NAME = PREFIX + "-crud-g"
SAME_NAME = PREFIX + "-crud-s"
PARENTS = PREFIX + "-parents"
IFN_C = ".*/tmp/%s/c" % PREFIX
CL_C = ".*%s-c.*" % PREFIX
IFN_G = ".*/tmp/%s/g" % PREFIX
CL_G = ".*%s-g.*" % PREFIX
IFN_R = ".*/tmp/%s/cr" % PREFIX
CL_R = ".*%s-cr.*" % PREFIX
ANCESTORS = {
    "parent_ifn_regex": ".*/tmp/%s/cp" % PREFIX,
    "parent_cl_regex": ".*%s-cp.*" % PREFIX,
    "grandparent_ifn_regex": ".*/tmp/%s/cg" % PREFIX,
    "grandparent_cl_regex": ".*%s-cg.*" % PREFIX,
}
NO_ANCESTORS = {field: "" for field in ANCESTORS}
# The fake IDs that the Sanitizer gave them.
HG = "00000000000000000000000000000002"
PARENTS_ID = "00000000000000000000000000000005"
CRUD_ID = "00000000000000000000000000000017"
HG2 = "00000000000000000000000000000018"
GLOBAL_ID = "00000000000000000000000000000019"
SAME_IDS = ["00000000000000000000000000000020", "00000000000000000000000000000021"]
# The ID that does not exist ("f" * 32 in the recorder), after sanitizing.
MISSING_ID = "00000000000000000000000000000006"
# An ID with hex letters, as the API returns them: lower case.
LETTERS_ID = "abcdef1234567890abcdef1234567890"

ERROR_MSG = "An error occurred while managing the IOA exclusion: "
GET_CRUD = ("get_ss_exclusion_rules_v2", {"ids": [CRUD_ID]})
BASE = {"name": CRUD_NAME, "pattern_id": "30113", "ifn_regex": IFN_C, "cl_regex": CL_C}


@pytest.fixture
def api(falcon_api, fixture):
    """Return a function that patches the module with recorded responses."""

    def make(**responses):
        return falcon_api(
            exclusion_utils,
            {
                method: [
                    case if isinstance(case, (dict, Exception)) else fixture("ioa_exclusion/" + case)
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
    """Return the search call that the module makes for a name."""
    return search_page(name, None)


def search_page(name, offset):
    """Return the search call of one page; the module reads every page."""
    return ("query_ss_exclusions", {"filter": "name:~'%s'" % name, "offset": offset, "limit": 500})


def get_call(ids):
    return ("get_ss_exclusion_rules_v2", {"ids": ids})


def update_call(**fields):
    return ("update_ss_exclusions", {"body": {"exclusions": [dict(id=CRUD_ID, **fields)]}})


def resource(fixture, case):
    return fixture("ioa_exclusion/" + case)["body"]["resources"][0]


def as_get(fixture, case):
    """Return a recorded write response of the CRUD exclusion as a get response.

    The recorder made one exclusion and changed it step by step; each create
    or update response holds the whole object after that step, as a get of
    the same ID returns it (crud_create and crud_get show this). Only the
    method and the status change.
    """
    response = copy.deepcopy(fixture("ioa_exclusion/" + case))
    response["method"] = "get_ss_exclusion_rules_v2"
    response["status_code"] = 200
    return response


def status_without_errors(fixture, case, status=500):
    """Return a recorded response with another status and errors: [].

    The tenant cannot give a 500 with no errors on demand, so this copies a
    recorded response and changes only the status and the errors.
    """
    response = copy.deepcopy(fixture("ioa_exclusion/" + case))
    response["status_code"] = status
    response["body"]["errors"] = []
    return response


def view(name=CRUD_NAME, pattern_id="30113", ifn=IFN_C, cl=CL_C, description="", host_groups=None,
         applied_globally=False, ancestors=None):
    out = {"name": name, "pattern_id": pattern_id, "ifn_regex": ifn, "cl_regex": cl}
    out.update(ancestors or NO_ANCESTORS)
    out["description"] = description
    out["host_groups"] = [HG] if host_groups is None else host_groups
    out["applied_globally"] = applied_globally
    return out


# Create


def test_create_on_host_groups(api, fixture, run_module):
    service = api(query_ss_exclusions=["query_empty"], create_ss_exclusions=["crud_create"])

    result = run_module(ioa_exclusion, dict(
        BASE, host_groups=[HG], description="Fixture description", comment="Fixture",
    ))

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert result["ioa_exclusion"] == resource(fixture, "crud_create")
    assert "diff" not in result
    assert service.calls == [
        search(CRUD_NAME),
        ("create_ss_exclusions", {"body": {"exclusions": [dict(
            BASE, host_groups=[HG], description="Fixture description", comment="Fixture",
        )]}}),
    ]


def test_create_global(api, fixture, run_module):
    service = api(query_ss_exclusions=["query_empty"], create_ss_exclusions=["crud_create_global"])

    result = run_module(ioa_exclusion, {
        "name": GLOBAL_NAME, "pattern_id": "30113", "ifn_regex": IFN_G, "cl_regex": CL_G, "apply_globally": True,
    })

    assert result["changed"] is True
    assert result["ioa_exclusion"]["applied_globally"] is True
    assert result["ioa_exclusion"] == resource(fixture, "crud_create_global")
    assert service.calls == [
        search(GLOBAL_NAME),
        ("create_ss_exclusions", {"body": {"exclusions": [{
            "name": GLOBAL_NAME, "pattern_id": "30113", "ifn_regex": IFN_G, "cl_regex": CL_G, "host_groups": ["all"],
        }]}}),
    ]


def test_create_with_ancestors_sends_all_four(api, run_module):
    service = api(query_ss_exclusions=["query_empty"], create_ss_exclusions=["crud_create"])

    run_module(ioa_exclusion, dict(BASE, host_groups=[HG], **ANCESTORS))

    assert service.called("create_ss_exclusions") == [
        {"body": {"exclusions": [dict(BASE, host_groups=[HG], **ANCESTORS)]}}
    ]


def test_create_empty_description_and_ancestors_not_sent(api, run_module):
    service = api(query_ss_exclusions=["query_empty"], create_ss_exclusions=["crud_create"])

    run_module(ioa_exclusion, dict(BASE, host_groups=[HG], description="", **NO_ANCESTORS))

    assert service.called("create_ss_exclusions") == [{"body": {"exclusions": [dict(BASE, host_groups=[HG])]}}]


def test_create_sends_group_ids_in_lower_case_once(api, run_module):
    service = api(query_ss_exclusions=["query_empty"], create_ss_exclusions=["crud_create"])

    run_module(ioa_exclusion, dict(BASE, host_groups=[" %s " % LETTERS_ID.upper(), LETTERS_ID]))

    assert service.called("create_ss_exclusions") == [{"body": {"exclusions": [dict(BASE, host_groups=[LETTERS_ID])]}}]


def test_create_check_mode(api, run_module):
    service = api(query_ss_exclusions=["query_empty"])

    result = run_module(
        ioa_exclusion, dict(BASE, host_groups=[HG], comment="Fixture", _ansible_diff=True), check_mode=True,
    )

    assert result["changed"] is True
    assert result["ioa_exclusion"] == dict(BASE, host_groups=[HG], applied_globally=False)
    assert result["diff"] == {"before": {}, "after": view()}
    assert service.calls == [search(CRUD_NAME)]


def test_create_global_check_mode(api, run_module):
    service = api(query_ss_exclusions=["query_empty"])

    result = run_module(ioa_exclusion, dict(BASE, apply_globally=True, _ansible_diff=True), check_mode=True)

    assert result["changed"] is True
    assert result["diff"]["after"] == view(host_groups=[], applied_globally=True)
    assert service.calls == [search(CRUD_NAME)]


def test_create_missing_fields_one_message(api, run_module):
    service = api(query_ss_exclusions=["query_empty"])

    result = run_module(ioa_exclusion, {"name": CRUD_NAME, "ifn_regex": IFN_C, "host_groups": [HG]})

    assert result["failed"] is True
    assert result["msg"] == "Creating an IOA exclusion needs these parameters: pattern_id, cl_regex"
    assert result["changed"] is False
    assert service.calls == [search(CRUD_NAME)]


def test_create_needs_groups_or_global(api, run_module):
    service = api(query_ss_exclusions=["query_empty"])

    result = run_module(ioa_exclusion, dict(BASE))

    assert result["failed"] is True
    assert result["msg"] == "Creating an IOA exclusion needs 'host_groups' or 'apply_globally: true'"
    assert result["changed"] is False
    assert service.calls == [search(CRUD_NAME)]


def test_create_apply_globally_false_needs_groups(api, run_module):
    service = api(query_ss_exclusions=["query_empty"])

    result = run_module(ioa_exclusion, dict(BASE, apply_globally=False))

    assert result["msg"] == ioa_exclusion.KIND.create_groups_msg
    assert service.calls == [search(CRUD_NAME)]


@pytest.mark.parametrize(
    "case, extra, msg",
    [
        ("crud_create_bad_pattern", {"pattern_id": "99999999"}, "pattern_id: The pattern_id '99999999' not found."),
        ("crud_create_missing_group", {"host_groups": [MISSING_ID]}, "host_groups: one or more host_groups not found."),
    ],
)
def test_create_error_fails_changed(api, run_module, case, extra, msg):
    service = api(query_ss_exclusions=["query_empty"], create_ss_exclusions=[case])

    result = run_module(ioa_exclusion, dict(dict(BASE, host_groups=[HG]), **extra))

    assert result["failed"] is True
    assert result["msg"] == msg
    assert result["changed"] is True
    assert [method for method, _kwargs in service.calls] == ["query_ss_exclusions", "create_ss_exclusions"]


def test_create_exception_reports_changed(api, run_module):
    service = api(query_ss_exclusions=["query_empty"], create_ss_exclusions=[Exception("timed out")])

    result = run_module(ioa_exclusion, dict(BASE, host_groups=[HG]))

    assert result["failed"] is True
    assert result["msg"] == ERROR_MSG + "timed out"
    assert result["changed"] is True
    assert [method for method, _kwargs in service.calls] == ["query_ss_exclusions", "create_ss_exclusions"]


def test_create_unexpected_status_fails_changed(api, fixture, run_module):
    service = api(
        query_ss_exclusions=["query_empty"], create_ss_exclusions=[status_without_errors(fixture, "crud_create")],
    )

    result = run_module(ioa_exclusion, dict(BASE, host_groups=[HG]))

    assert result["msg"] == "Unexpected status 500 while managing the IOA exclusion"
    assert result["changed"] is True
    assert len(service.calls) == 2


# Find by name


def test_present_by_name_no_change(api, run_module, fixture):
    service = api(query_ss_exclusions=["crud_query_by_name"], get_ss_exclusion_rules_v2=["crud_get"])

    result = run_module(ioa_exclusion, dict(BASE, host_groups=[HG], description="Fixture description", comment="x"))

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert result["ioa_exclusion"] == resource(fixture, "crud_get")
    assert service.calls == [search(CRUD_NAME), GET_CRUD]


def test_find_by_name_drops_other_names(api, fixture, run_module):
    """The ~ filter matches words in any case; another case is not this exclusion."""
    get = copy.deepcopy(fixture("ioa_exclusion/crud_get"))
    get["body"]["resources"][0]["name"] = CRUD_NAME.upper()
    service = api(query_ss_exclusions=["crud_query_by_name"], get_ss_exclusion_rules_v2=[get])

    result = run_module(ioa_exclusion, dict(BASE, host_groups=[HG]), check_mode=True)

    assert result["changed"] is True
    assert result["ioa_exclusion"]["name"] == CRUD_NAME
    assert service.calls == [search(CRUD_NAME), GET_CRUD]


def test_same_name_twice_fails(api, run_module):
    service = api(query_ss_exclusions=["crud_query_by_name_same"], get_ss_exclusion_rules_v2=["crud_get_name_same"])

    result = run_module(ioa_exclusion, {"name": SAME_NAME, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "More than one IOA exclusion has the name %s; use ioa_exclusion_id" % SAME_NAME
    assert result["changed"] is False
    assert service.calls == [search(SAME_NAME), get_call(SAME_IDS)]


def query_page(fixture, case, offset, total):
    """Return a recorded name search as one page of a longer search.

    The recorder does not make 501 exclusions with one name, so the tenant
    cannot give a second page with the module's kwargs. This copies a
    recorded search and sets the offset of the next page and the total.
    """
    response = copy.deepcopy(fixture("ioa_exclusion/" + case))
    response["body"]["meta"]["pagination"]["offset"] = offset
    response["body"]["meta"]["pagination"]["total"] = total
    return response


def test_find_by_name_reads_every_page(api, fixture, run_module):
    """The ~ filter can match many names; the exact name is only on the second page.

    No recorded get returns the exclusions of both pages, so this joins the
    recorded gets of the two searches.
    """
    get = copy.deepcopy(fixture("ioa_exclusion/crud_get_name_same"))
    get["body"]["resources"].extend(fixture("ioa_exclusion/crud_get")["body"]["resources"])
    service = api(
        query_ss_exclusions=[
            query_page(fixture, "crud_query_by_name_same", 2, 3),
            query_page(fixture, "crud_query_by_name", 3, 3),
        ],
        get_ss_exclusion_rules_v2=[get],
    )

    result = run_module(ioa_exclusion, dict(BASE, host_groups=[HG], description="Fixture description"))

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert result["ioa_exclusion"] == resource(fixture, "crud_get")
    # The next offset is the number of IDs read so far.
    assert service.calls == [
        search_page(CRUD_NAME, None),
        search_page(CRUD_NAME, 2),
        get_call(SAME_IDS + [CRUD_ID]),
    ]


def test_find_by_name_same_id_on_two_pages_is_one_exclusion(api, fixture, run_module):
    """An ID on two search pages is one exclusion, not a duplicate name.

    The tenant cannot move an exclusion between pages on demand, so this
    gives the recorded search of one exclusion as both pages.
    """
    service = api(
        query_ss_exclusions=[
            query_page(fixture, "crud_query_by_name", 1, 2),
            query_page(fixture, "crud_query_by_name", 2, 2),
        ],
        get_ss_exclusion_rules_v2=["crud_get"],
    )

    result = run_module(ioa_exclusion, dict(BASE, host_groups=[HG], description="Fixture description"))

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert result["ioa_exclusion"] == resource(fixture, "crud_get")
    assert service.calls == [
        search_page(CRUD_NAME, None),
        search_page(CRUD_NAME, 1),
        get_call([CRUD_ID]),
    ]


def test_find_by_name_more_than_500_ids_splits_the_get_calls(api, fixture, run_module):
    """Get the found IDs in calls of at most 500.

    The recorder does not make 501 exclusions, so this copies the recorded
    crud_query_by_name with 501 IDs. The first get returns crud_get and the
    second the two other names of crud_get_name_same.
    """
    # 500 other IDs; none of them is CRUD_ID, which the module would read once.
    ids = [CRUD_ID] + ["%032x" % i for i in range(0x1000, 0x1000 + 500)]
    query = query_page(fixture, "crud_query_by_name", 501, 501)
    query["body"]["resources"] = ids
    service = api(query_ss_exclusions=[query], get_ss_exclusion_rules_v2=["crud_get", "crud_get_name_same"])

    result = run_module(ioa_exclusion, {"name": CRUD_NAME, "state": "absent"}, check_mode=True)

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert service.calls == [search(CRUD_NAME), get_call(ids[:500]), get_call(ids[500:])]


def test_name_escaped_in_filter(api, run_module):
    service = api(query_ss_exclusions=["query_empty"])

    run_module(ioa_exclusion, {"name": "it's a\\b", "state": "absent"})

    assert service.calls == [("query_ss_exclusions", {"filter": "name:~'it\\'s a\\\\b'", "offset": None, "limit": 500})]


def test_deleted_between_search_and_get_keeps_others(api, fixture, run_module):
    """get_deleted is a 404 for the missing ID, with the parents exclusion in resources.

    No recorded search returns those two IDs, so this copies a recorded
    search and puts in the IDs that get_deleted asked for.
    """
    query = copy.deepcopy(fixture("ioa_exclusion/query_by_name"))
    query["body"]["resources"] = [PARENTS_ID, MISSING_ID]
    service = api(query_ss_exclusions=[query], get_ss_exclusion_rules_v2=["get_deleted"])

    result = run_module(ioa_exclusion, {"name": PARENTS, "state": "absent"}, check_mode=True)

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert service.calls == [search(PARENTS), get_call([PARENTS_ID, MISSING_ID])]


def test_get_404_for_other_id_fails(api, fixture, run_module):
    """A 404 that names an ID the module did not ask for is not a deleted exclusion."""
    service = api(query_ss_exclusions=["crud_query_by_name"], get_ss_exclusion_rules_v2=["get_deleted"])

    result = run_module(ioa_exclusion, {"name": CRUD_NAME, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "No resource found with ID %s" % MISSING_ID
    assert service.calls == [search(CRUD_NAME), GET_CRUD]


def test_query_error_fails(api, run_module):
    service = api(query_ss_exclusions=["query_bad_filter"])

    result = run_module(ioa_exclusion, {"name": CRUD_NAME, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"].startswith("Internal Server Error")
    assert result["changed"] is False
    # The search is retried after a 5xx, then the module fails.
    assert service.calls == [search(CRUD_NAME)] * (1 + falconpy_utils.SERVER_ERROR_RETRIES)


def test_get_after_search_error_fails(api, fixture, run_module):
    service = api(
        query_ss_exclusions=["crud_query_by_name"],
        get_ss_exclusion_rules_v2=[status_without_errors(fixture, "crud_get")],
    )

    result = run_module(ioa_exclusion, {"name": CRUD_NAME, "state": "absent"})

    assert result["msg"] == "Unexpected status 500 while managing the IOA exclusion"
    assert result["changed"] is False
    # The get is retried after a 5xx, then the module fails.
    assert service.calls == [search(CRUD_NAME)] + [GET_CRUD] * (1 + falconpy_utils.SERVER_ERROR_RETRIES)


def test_read_exception_reports_unchanged(api, run_module):
    service = api(query_ss_exclusions=[Exception("boom")])

    result = run_module(ioa_exclusion, {"name": CRUD_NAME, "state": "absent"})

    assert result["msg"] == ERROR_MSG + "boom"
    assert result["changed"] is False
    assert service.calls == [search(CRUD_NAME)]


# Find by ID


def test_id_lowercased_and_stripped(api, fixture, run_module):
    get = copy.deepcopy(fixture("ioa_exclusion/crud_get"))
    get["body"]["resources"][0]["id"] = LETTERS_ID
    service = api(get_ss_exclusion_rules_v2=[get])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": " %s " % LETTERS_ID.upper(), "state": "absent"},
                        check_mode=True)

    assert result["changed"] is True
    assert service.calls == [get_call([LETTERS_ID])]


def test_get_by_id_ignores_another_id(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=["crud_get"])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": LETTERS_ID, "state": "absent"})

    assert result["changed"] is False
    assert service.calls == [get_call([LETTERS_ID])]


def test_present_missing_id_fails(api, run_module):
    service = api(get_ss_exclusion_rules_v2=["get_missing"])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": MISSING_ID, "description": "x"})

    assert result["failed"] is True
    assert result["msg"] == "IOA exclusion not found: %s" % MISSING_ID
    assert result["changed"] is False
    assert service.calls == [get_call([MISSING_ID])]


def test_absent_missing_id_no_change(api, run_module):
    service = api(get_ss_exclusion_rules_v2=["get_missing"])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": MISSING_ID, "state": "absent"})

    assert result["changed"] is False
    assert not result.get("failed")
    assert service.calls == [get_call([MISSING_ID])]


def test_get_by_id_error_fails(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=[status_without_errors(fixture, "crud_get", 403)])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "state": "absent"})

    assert result["msg"] == "Unexpected status 403 while managing the IOA exclusion"
    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


# Update


@pytest.mark.parametrize(
    "current, args, sent, case",
    [
        ("crud_create", {"description": "Updated description"}, {"description": "Updated description"},
         "crud_update_description"),
        ("crud_update_description", {"description": ""}, {"description": ""}, "crud_update_description_clear"),
        ("crud_update_groups_purge", {"pattern_id": "30220"}, {"pattern_id": "30220"}, "crud_update_pattern"),
        ("crud_update_pattern", {"name": RENAMED}, {"name": RENAMED}, "crud_update_name"),
        ("crud_update_name", {"ifn_regex": IFN_R, "cl_regex": CL_R},
         {"ifn_regex": IFN_R, "cl_regex": CL_R}, "crud_update_regex"),
    ],
)
def test_update_one_field(api, fixture, run_module, current, args, sent, case):
    service = api(get_ss_exclusion_rules_v2=[as_get(fixture, current)], update_ss_exclusions=[case])

    result = run_module(ioa_exclusion, dict({"ioa_exclusion_id": CRUD_ID}, **args))

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is True
    assert result["ioa_exclusion"] == resource(fixture, case)
    assert service.calls == [GET_CRUD, update_call(**sent)]


def test_update_with_comment(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=[as_get(fixture, "crud_update_pattern")],
                  update_ss_exclusions=["crud_update_name"])

    run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "name": RENAMED, "comment": "Fixture rename"})

    assert service.calls == [GET_CRUD, update_call(name=RENAMED, comment="Fixture rename")]


def test_name_by_name_is_not_an_update(api, run_module):
    service = api(query_ss_exclusions=["crud_query_by_name"], get_ss_exclusion_rules_v2=["crud_get"])

    result = run_module(ioa_exclusion, {"name": CRUD_NAME})

    assert result["changed"] is False
    assert service.calls == [search(CRUD_NAME), GET_CRUD]


def test_comment_alone_is_not_a_change(api, run_module):
    service = api(get_ss_exclusion_rules_v2=["crud_get"])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "comment": "Other"})

    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_pattern_id_stripped_compare(api, run_module):
    service = api(get_ss_exclusion_rules_v2=["crud_get"])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "pattern_id": " 30113 "})

    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_set_ancestors_sends_all_four(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=[as_get(fixture, "crud_update_description_clear")],
                  update_ss_exclusions=["crud_update_ancestors"])

    result = run_module(ioa_exclusion, dict({"ioa_exclusion_id": CRUD_ID}, **ANCESTORS))

    assert result["changed"] is True
    assert service.calls == [GET_CRUD, update_call(**ANCESTORS)]


def test_one_ancestor_differs_sends_all_four(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=[as_get(fixture, "crud_update_ancestors")],
                  update_ss_exclusions=["crud_update_ancestors"])
    wanted = dict(ANCESTORS)
    wanted["grandparent_cl_regex"] = ".*other.*"

    run_module(ioa_exclusion, dict({"ioa_exclusion_id": CRUD_ID}, **wanted))

    assert service.calls == [GET_CRUD, update_call(**wanted)]


def test_clear_ancestors(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=[as_get(fixture, "crud_update_ancestors")],
                  update_ss_exclusions=["crud_update_ancestors_clear"])

    result = run_module(ioa_exclusion, dict({"ioa_exclusion_id": CRUD_ID}, **NO_ANCESTORS))

    assert result["changed"] is True
    assert result["ioa_exclusion"] == resource(fixture, "crud_update_ancestors_clear")
    assert service.calls == [GET_CRUD, update_call(**NO_ANCESTORS)]


def test_same_ancestors_no_change(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=[as_get(fixture, "crud_update_ancestors")])

    result = run_module(ioa_exclusion, dict({"ioa_exclusion_id": CRUD_ID}, **ANCESTORS))

    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_same_values_no_write(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=[as_get(fixture, "crud_update_ancestors")])

    result = run_module(ioa_exclusion, dict(
        BASE, ioa_exclusion_id=CRUD_ID, description="", host_groups=[HG], apply_globally=False, **ANCESTORS
    ))

    assert result["changed"] is False
    assert "diff" not in result
    assert service.calls == [GET_CRUD]


def test_update_check_mode_and_diff(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=["crud_get"])

    result = run_module(
        ioa_exclusion,
        {"ioa_exclusion_id": CRUD_ID, "description": "Updated description", "_ansible_diff": True},
        check_mode=True,
    )

    assert result["changed"] is True
    assert result["ioa_exclusion"] == resource(fixture, "crud_get")
    assert result["diff"] == {
        "before": view(description="Fixture description"),
        "after": view(description="Updated description"),
    }
    assert service.calls == [GET_CRUD]


def test_diff_on_update(api, fixture, run_module):
    api(get_ss_exclusion_rules_v2=["crud_get"], update_ss_exclusions=["crud_update_description"])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "description": "Updated description",
                                        "_ansible_diff": True})

    assert result["diff"]["before"]["description"] == "Fixture description"
    assert result["diff"]["after"]["description"] == "Updated description"


def test_no_diff_without_diff_mode(api, run_module):
    api(get_ss_exclusion_rules_v2=["crud_get"], update_ss_exclusions=["crud_update_description"])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "description": "Updated description"})

    assert result["changed"] is True
    assert "diff" not in result


def test_update_missing_fails_changed(api, fixture, run_module):
    # The exclusion is deleted between the get and the update.
    service = api(get_ss_exclusion_rules_v2=["crud_get"], update_ss_exclusions=["crud_update_missing"])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "description": "Missing"})

    assert result["failed"] is True
    assert result["msg"] == "No resource found with ID %s" % MISSING_ID
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, update_call(description="Missing")]


def test_write_exception_reports_changed(api, run_module):
    service = api(get_ss_exclusion_rules_v2=["crud_get"], update_ss_exclusions=[Exception("timed out")])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "description": "x"})

    assert result["msg"] == ERROR_MSG + "timed out"
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, update_call(description="x")]


def test_changed_does_not_leak_between_runs(api, run_module):
    api(query_ss_exclusions=["query_empty"], create_ss_exclusions=["crud_create"])
    first = run_module(ioa_exclusion, dict(BASE, host_groups=[HG]))
    assert first["changed"] is True

    api(query_ss_exclusions=[Exception("connection reset")])
    second = run_module(ioa_exclusion, {"name": CRUD_NAME, "state": "absent"})

    assert second["msg"] == ERROR_MSG + "connection reset"
    assert second["changed"] is False


# Host groups


def test_add_host_group_keeps_current(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=["crud_get"], update_ss_exclusions=["crud_update_groups"])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "host_groups": [HG2]})

    assert result["changed"] is True
    assert result["ioa_exclusion"] == resource(fixture, "crud_update_groups")
    assert service.calls == [GET_CRUD, update_call(host_groups=[HG, HG2])]


def test_host_group_already_there_no_change(api, run_module):
    service = api(get_ss_exclusion_rules_v2=["crud_get"])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "host_groups": [HG]})

    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_purge_host_groups(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=[as_get(fixture, "crud_update_groups")],
                  update_ss_exclusions=["crud_update_groups_purge"])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "host_groups": [HG2], "purge_host_groups": True})

    assert result["changed"] is True
    assert service.calls == [GET_CRUD, update_call(host_groups=[HG2])]


def test_purge_same_groups_other_order_no_change(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=[as_get(fixture, "crud_update_groups")])

    result = run_module(
        ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "host_groups": [HG2, HG], "purge_host_groups": True},
    )

    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_upper_case_current_group_id_compares_equal(api, fixture, run_module):
    """The API stores a host group ID as sent, also in upper case.

    The Sanitizer gives digit-only IDs, so this copy puts in a hex ID with
    letters in upper case, as the IOA API returns host_groups: ID strings.
    """
    get = as_get(fixture, "crud_get")
    get["body"]["resources"][0]["host_groups"] = [LETTERS_ID.upper()]
    service = api(get_ss_exclusion_rules_v2=[get], update_ss_exclusions=["crud_update_groups"])

    same = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "host_groups": [LETTERS_ID],
                                      "purge_host_groups": True})
    assert same["changed"] is False

    run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "host_groups": [HG2]})
    assert service.calls == [GET_CRUD, GET_CRUD, update_call(host_groups=[LETTERS_ID, HG2])]


def test_update_to_global(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=[as_get(fixture, "crud_update_groups_purge")],
                  update_ss_exclusions=["crud_update_global"])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "apply_globally": True, "_ansible_diff": True})

    assert result["changed"] is True
    assert result["ioa_exclusion"]["applied_globally"] is True
    assert result["diff"]["after"]["host_groups"] == []
    assert result["diff"]["after"]["applied_globally"] is True
    assert service.calls == [GET_CRUD, update_call(host_groups=["all"])]


def test_global_already_no_change(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=[as_get(fixture, "crud_update_global")])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "apply_globally": True})

    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_update_from_global(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=[as_get(fixture, "crud_update_global")],
                  update_ss_exclusions=["crud_update_from_global"])

    result = run_module(ioa_exclusion, {
        "ioa_exclusion_id": CRUD_ID, "host_groups": [HG], "apply_globally": False, "purge_host_groups": True,
        "_ansible_diff": True,
    })

    assert result["changed"] is True
    assert result["diff"]["before"]["applied_globally"] is True
    assert result["diff"]["after"] == dict(result["diff"]["before"], host_groups=[HG], applied_globally=False)
    assert service.calls == [GET_CRUD, update_call(host_groups=[HG])]


@pytest.mark.parametrize(
    "args",
    [
        {"host_groups": [HG]},
        {"host_groups": [HG], "purge_host_groups": True},
        {"host_groups": [HG], "apply_globally": False},
        {"apply_globally": False},
    ],
)
def test_from_global_needs_false_and_purge(api, fixture, run_module, args):
    service = api(get_ss_exclusion_rules_v2=[as_get(fixture, "crud_update_global")])

    result = run_module(ioa_exclusion, dict({"ioa_exclusion_id": CRUD_ID}, **args))

    assert result["failed"] is True
    assert result["msg"] == exclusion_utils.GLOBAL_CURRENT_MSG
    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


def test_apply_globally_false_on_groups_no_change(api, run_module):
    service = api(get_ss_exclusion_rules_v2=["crud_get"])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "apply_globally": False})

    assert result["changed"] is False
    assert service.calls == [GET_CRUD]


# Delete


def test_absent_by_name_with_comment(api, run_module):
    service = api(query_ss_exclusions=["crud_query_by_name"], get_ss_exclusion_rules_v2=["crud_get"],
                  delete_ss_exclusions=["crud_delete"])

    result = run_module(ioa_exclusion, {"name": CRUD_NAME, "state": "absent", "comment": "Fixture delete"})

    assert result["changed"] is True
    assert "ioa_exclusion" not in result
    assert service.calls == [
        search(CRUD_NAME), GET_CRUD,
        ("delete_ss_exclusions", {"ids": [CRUD_ID], "comment": "Fixture delete"}),
    ]


def test_absent_global_by_id(api, fixture, run_module):
    get = as_get(fixture, "crud_create_global")
    service = api(get_ss_exclusion_rules_v2=[get], delete_ss_exclusions=["crud_delete_global"])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": GLOBAL_ID, "state": "absent"})

    assert result["changed"] is True
    assert service.calls == [get_call([GLOBAL_ID]), ("delete_ss_exclusions", {"ids": [GLOBAL_ID]})]


@pytest.mark.parametrize("args", [{"host_groups": []}, {"host_groups": ["all"]}, {"apply_globally": True,
                                                                                  "host_groups": [HG]},
                                  {"parent_ifn_regex": "x"}, {"name": "!!!"}])
def test_absent_ignores_create_options(api, run_module, args):
    service = api(get_ss_exclusion_rules_v2=["get_missing"])

    result = run_module(ioa_exclusion, dict({"ioa_exclusion_id": MISSING_ID, "state": "absent"}, **args))

    assert not result.get("failed"), result.get("msg")
    assert service.calls == [get_call([MISSING_ID])]


def test_absent_check_mode(api, run_module):
    service = api(get_ss_exclusion_rules_v2=["crud_get"])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "state": "absent", "_ansible_diff": True},
                        check_mode=True)

    assert result["changed"] is True
    assert result["diff"] == {"before": view(description="Fixture description"), "after": {}}
    assert service.calls == [GET_CRUD]


def delete_missing(fixture, object_id):
    """Return the recorded delete 404 with its error naming object_id.

    crud_delete_missing was recorded for the ID that does not exist, so this
    copies it and names the deleted ID, as the API does for the ID it was sent.
    """
    response = copy.deepcopy(fixture("ioa_exclusion/crud_delete_missing"))
    for err in response["body"]["errors"]:
        err["message"] = "No resource found with ID %s" % object_id
    return response


def test_deleted_before_delete_is_no_change(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=["crud_get"], delete_ss_exclusions=[delete_missing(fixture, CRUD_ID)])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "state": "absent", "_ansible_diff": True})

    assert not result.get("failed"), result.get("msg")
    assert result["changed"] is False
    assert "diff" not in result
    assert service.calls == [GET_CRUD, ("delete_ss_exclusions", {"ids": [CRUD_ID]})]


def test_delete_route_404_fails_changed(api, fixture, run_module):
    """A delete 404 whose error names no deleted ID is not "already deleted".

    The tenant cannot give a route 404 on demand, so this copies the recorded
    crud_delete_missing and puts in a bare route error.
    """
    response = copy.deepcopy(fixture("ioa_exclusion/crud_delete_missing"))
    response["body"]["errors"] = [{"code": 404, "message": "Not Found"}]
    service = api(get_ss_exclusion_rules_v2=["crud_get"], delete_ss_exclusions=[response])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "state": "absent"})

    assert result["failed"] is True
    assert result["msg"] == "Not Found"
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, ("delete_ss_exclusions", {"ids": [CRUD_ID]})]


def test_delete_error_fails_changed(api, fixture, run_module):
    service = api(get_ss_exclusion_rules_v2=["crud_get"],
                  delete_ss_exclusions=[status_without_errors(fixture, "crud_delete_missing", 404)])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "state": "absent"})

    assert result["msg"] == "Unexpected status 404 while managing the IOA exclusion"
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, ("delete_ss_exclusions", {"ids": [CRUD_ID]})]


def test_delete_exception_reports_changed(api, run_module):
    service = api(get_ss_exclusion_rules_v2=["crud_get"], delete_ss_exclusions=[Exception("timed out")])

    result = run_module(ioa_exclusion, {"ioa_exclusion_id": CRUD_ID, "state": "absent"})

    assert result["msg"] == ERROR_MSG + "timed out"
    # current behavior: handle_absent sets changed before the delete call.
    assert result["changed"] is True
    assert service.calls == [GET_CRUD, ("delete_ss_exclusions", {"ids": [CRUD_ID]})]


def test_absent_not_found(api, run_module):
    service = api(query_ss_exclusions=["query_empty"])

    result = run_module(ioa_exclusion, {"name": CRUD_NAME, "state": "absent"})

    assert result["changed"] is False
    assert service.calls == [search(CRUD_NAME)]


# Arguments


@pytest.mark.parametrize(
    "args, msg",
    [
        ({"name": " "}, "Parameter 'name' must not be empty"),
        ({"ioa_exclusion_id": " "}, "Parameter 'ioa_exclusion_id' must not be empty"),
        ({"name": CRUD_NAME, "pattern_id": " "}, "Parameter 'pattern_id' must not be empty"),
        ({"name": CRUD_NAME, "host_groups": []}, exclusion_utils.EMPTY_GROUPS_MSG),
        ({"name": CRUD_NAME, "host_groups": [HG, " "]}, "Parameter 'host_groups' must not contain an empty ID"),
        (
            {"name": CRUD_NAME, "host_groups": [HG, " ALL "]},
            "Parameter 'host_groups' must not contain 'all'; use apply_globally to apply the exclusion to all hosts",
        ),
        (
            {"name": CRUD_NAME, "host_groups": [HG], "apply_globally": True},
            "Parameters 'apply_globally: true' and 'host_groups' are mutually exclusive",
        ),
        (dict(BASE, name="it's", host_groups=[HG]), ioa_exclusion.NAME_MSG),
        (dict(BASE, name="a\\b", host_groups=[HG]), ioa_exclusion.NAME_MSG),
        (dict(BASE, name="a/b", host_groups=[HG]), ioa_exclusion.NAME_MSG),
        (dict(BASE, name="a(b)", host_groups=[HG]), ioa_exclusion.NAME_MSG),
        (dict(BASE, name="!!!", host_groups=[HG]), ioa_exclusion.NAME_MSG),
        ({"ioa_exclusion_id": CRUD_ID, "name": "it's"}, ioa_exclusion.NAME_MSG),
        ({"ioa_exclusion_id": CRUD_ID, "name": "a,b"}, ioa_exclusion.NAME_MSG),
        ({"ioa_exclusion_id": CRUD_ID, "name": "-_:;.!"}, ioa_exclusion.NAME_MSG),
        ({"state": "absent"}, "one of the following is required: name, ioa_exclusion_id"),
        ({"name": CRUD_NAME, "parent_ifn_regex": "x"}, ioa_exclusion.ANCESTOR_MSG),
        ({"ioa_exclusion_id": CRUD_ID, "parent_ifn_regex": "x", "parent_cl_regex": "", "grandparent_ifn_regex": "",
          "grandparent_cl_regex": ""}, ioa_exclusion.ANCESTOR_MSG),
        ({"ioa_exclusion_id": CRUD_ID, "parent_ifn_regex": "", "parent_cl_regex": "",
          "grandparent_ifn_regex": ""}, ioa_exclusion.ANCESTOR_MSG),
    ],
)
def test_invalid_arguments(api, run_module, args, msg):
    service = api()

    result = run_module(ioa_exclusion, args)

    assert result["failed"] is True
    assert result["msg"] == msg
    assert service.calls == []


def test_falconpy_below_1_6_1_fails(api, run_module, monkeypatch):
    monkeypatch.setattr(falconpy_utils, "_VERSION", "1.6.0")
    service = api()

    result = run_module(ioa_exclusion, {"name": CRUD_NAME})

    assert result["failed"] is True
    assert result["msg"] == "Unsupported FalconPy version: 1.6.0. Upgrade to 1.6.1 or higher."
    assert service.calls == []


def test_missing_falconpy_fails(api, run_module, monkeypatch):
    monkeypatch.setattr(ioa_exclusion, "HAS_FALCONPY", False)
    monkeypatch.setattr(ioa_exclusion, "FALCONPY_IMPORT_ERROR", "ImportError: falconpy")
    service = api()

    result = run_module(ioa_exclusion, {"name": CRUD_NAME})

    assert result["failed"] is True
    assert result["msg"] == missing_required_lib("falconpy")
    assert service.calls == []
