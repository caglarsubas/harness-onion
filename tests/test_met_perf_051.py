"""Exact source lineage for MET-PERF-051; one part in one K = 0 step: ci/pytest_diagnostics.py writes one diagnostic record for each passed test, record version 3; the head keeps the full fan-in (8 own and 130 predecessor routes, every catalog walk and round trip, the full payload loop), reads the current catalog through the head's era reader (C18 amended 2), and the semantic check (the commands, V1, V2, E2, E3, V4, V6) has a failing case for every refusal, each on plain data."""
import ast
import json
from copy import deepcopy
import os
import re
from pathlib import Path
from types import MappingProxyType

import pytest

from scripts import validate_met_perf_051 as profile
from scripts import validate_met_036 as m036
from scripts import validate_met_035 as m035
from scripts import validate_met_034 as m034
from scripts import validate_met_033 as m033
from scripts import validate_met_032 as m032
from scripts import validate_met_031 as m031
from scripts import validate_met_030 as m030
from scripts import validate_met_029 as m029
from scripts import validate_met_028 as m028
from scripts import validate_met_027 as m027
from scripts import validate_met_026 as m026
from scripts import validate_met_025 as m025
from scripts import validate_met_024 as m024
from scripts import validate_met_023 as m023
from scripts import validate_met_022 as m022
from scripts import validate_met_021 as m021
from scripts import validate_met_020 as m020
from scripts import validate_met_019 as m019
from scripts import validate_met_018 as m018
from scripts import validate_met_017 as m017
from scripts import validate_met_016 as m016
from scripts import validate_met_015 as m015
from scripts import validate_met_014 as m014
from scripts import validate_met_013 as m013
from scripts import validate_met_012 as m012
from scripts import validate_met_011 as m011
from scripts import validate_met_010 as m010
from scripts import validate_met_009 as m009
from scripts import validate_met_perf_050 as p050
from scripts import validate_met_008 as m008
from scripts import validate_met_007 as m007
from scripts import validate_met_006 as m006
from scripts import validate_met_perf_049 as p049
from scripts import validate_met_adopt_008 as a008
from scripts import validate_met_registry_001 as r001
from scripts import validate_met_verify_007 as v007
from scripts import validate_met_perf_047 as p047
from scripts import validate_authority_map as a007
from scripts import validate_met_perf_046 as v046
from scripts import validate_met_verify_006 as v006
from scripts import validate_met_sector_005 as sec5
from scripts import validate_met_perf_045 as perf45
from scripts import validate_met_sector_004 as sec4
from scripts import validate_met_verify_005 as vf5
from scripts import validate_met_sector_003 as sec3
from scripts import validate_chain_product_publish as cpp
from scripts import validate_release_profile as adopt6
from scripts import validate_edge_record_v12 as ev12
from scripts import validate_met_perf_043 as perf43
from scripts import validate_met_gov_005 as gov5
from scripts import validate_met_adopt_005 as adopt5
from scripts import validate_met_gov_004 as gov4
from scripts import validate_met_linux_008 as ml8
from scripts import validate_policy_observation_digests_v2 as pod2
from scripts import validate_met_linux_009 as ml9
from scripts import validate_linux_probe_kit_admission as lpka
from scripts import validate_linux_probe_interface as lpi
from scripts import validate_linux_probe_kit_gate as lkg
from scripts import validate_probe_kit_scope as pks
from scripts import validate_review_record as rrv
from scripts import validate_policy_observation_digests as pod
from scripts import validate_evolution_surface as evs
from scripts import validate_edge_record_v9 as e9
from scripts import validate_chain_compaction as ccomp
from scripts import validate_i06_backend_profile_v4 as i6v4
from scripts import validate_diagnostic_caps as dcap
from scripts import validate_native_profile_v5 as np5
from scripts import validate_lab_run_plan as lrp
from scripts import validate_w03_plan_amend_3 as wpa3
from scripts import validate_compiled_filter_programs_v3 as cfp3
from scripts import validate_seccomp_observer_listener as sol
from scripts import validate_selinux_matrix_v4 as mx6
from scripts import validate_native_profile_v4 as np4
from scripts import validate_topology_coordination as tcv1
from scripts import validate_w03_plan_amend_2 as wpa2
from scripts import validate_license_amendment_v2 as la2
from scripts import validate_i05_gate_channel_v4 as i5v4
from scripts import validate_chain_depth_headroom as cdh
from scripts import validate_compiled_filter_programs_v2 as cfp2
from scripts import validate_selinux_matrix_v3 as smx
from scripts import validate_pytest_headroom as phr
from scripts import validate_seccomp_v4 as sv4
from scripts import validate_host_interface_hs43 as hs43
from scripts import validate_research_adoption_v3 as rav3
from scripts import validate_load_deadlines as deadlines
from scripts import validate_run_events as events
from scripts import validate_compiled_filter_programs as filters
from scripts import validate_agent_loop as loop
from scripts import validate_run_manifest as manifest
from scripts import validate_verdict_ledger as ledger
from scripts import validate_research_adoption_v2 as adoption
from scripts import validate_w03_amendment as amendment
from scripts import validate_parallel_suite_followup as bprofile
from scripts import validate_w02_notes_errata as mprofile
from scripts import validate_enforcement_test_plan as eprofile
from scripts import validate_license_amendment as lprofile
from scripts import validate_seccomp_v3 as fprofile
from scripts import validate_backend_distribution as oprofile
from scripts import validate_w01_amendment as uprofile
from scripts import validate_seccomp_allowlists as jprofile
from scripts import validate_sector_catalog as kprofile
from scripts import validate_selinux_replay as tprofile
from scripts import validate_parallel_suite as zprofile
from scripts import validate_selinux_matrix_v2 as yprofile
from scripts import validate_admission_channel_v3 as xprofile
from scripts import validate_i07_policy_write_v2 as pprofile
from scripts import validate_admission_semantics_v2 as aprofile
from scripts import validate_i06_backend_profile_v2 as vprofile
from scripts import validate_i05_gate_channel_v2 as cprofile
from scripts import validate_native_profile_v3 as qprofile
from scripts import validate_verify_headroom as hprofile
from scripts import validate_sector_direction as dprofile
from scripts import validate_selinux_matrix as sprofile
from scripts import validate_i07_policy_write as wprofile
from scripts import validate_projection_reuse as rprofile
from scripts import validate_i05_gate_channel as gprofile
from scripts import validate_i06_backend_profile as iprofile
from scripts import validate_native_profile_v2 as nprofile
from scripts import validate_host_interface_resolution as resolution
from scripts import validate_dedicated_verifier_account as account
from scripts import validate_isolated_network_canary as canary
from scripts import validate_isolated_offline_runner as isolated
from scripts import validate_portable_warm_snapshot_temp as portable
from scripts import validate_in_session_predecessor_proof as proof
from scripts import validate_linear_history_rechecks as recheck
from scripts import validate_owner_verifier as verifier
from scripts import validate_linux_runner_contract as linux
from scripts import validate_packet_schema_performance as performance
from scripts import validate_ci_runner_admission as runner
from scripts import validate_unified_roadmap as roadmap
from scripts.safe_yaml import safe_load


def current_catalog_names():
    """The current catalog's names (C18 amended 2; CONTRACT_294 erratum E6): every bridged head takes the current
    catalog and refuses any other, so this one helper lists the names; it reads no file's bytes."""
    return sorted(path.stem for path in (profile.ROOT / "task-packets").glob("*.yaml"))


def packets():
    """The current catalog: names from current_catalog_names(), each file's bytes through the head's era reader."""
    return {name: safe_load(profile.reviewed_bytes("task-packets/" + name + ".yaml"))
            for name in current_catalog_names()}


def layer_packets():
    # The newer MET-PERF-052 layer is projected away before this layer's payload checks.
    return profile.successor.historical_catalog(packets())


def changed_test():
    return next(path for path in profile._PROJECTION_RULES if path.startswith("tests/"))


def test_exact_current_source_and_complete_history_chain():
    assert profile.validate() is None
    current = packets()
    accepted = profile.historical_catalog(current)
    assert len(current) == 383 and len(accepted) == 354
    assert set(accepted) == set(current) - {profile.NEW_PACKET, profile.successor.NEW_PACKET, *profile.successor.PRODUCT_PACKETS,
                                            profile.successor.successor.NEW_PACKET,
                                            *profile.successor.successor.PRODUCT_PACKETS,
                                            profile.successor.successor.successor.NEW_PACKET,
                                            *profile.successor.successor.successor.PRODUCT_PACKETS,
                                            profile.successor.successor.successor.successor.NEW_PACKET,
                                            *profile.successor.successor.successor.successor.PRODUCT_PACKETS,
                                            profile.successor.successor.successor.successor.successor.NEW_PACKET,
                                            *profile.successor.successor.successor.successor.successor.PRODUCT_PACKETS,
                                            profile.successor.successor.successor.successor.successor.successor.NEW_PACKET,
                                            *profile.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS}
    assert len(m036.historical_catalog(current)) == 351
    assert len(m035.historical_catalog(current)) == 350
    assert len(m034.historical_catalog(current)) == 349
    assert len(m033.historical_catalog(current)) == 347
    assert len(m032.historical_catalog(current)) == 346
    assert len(m031.historical_catalog(current)) == 344
    assert len(m030.historical_catalog(current)) == 343
    assert len(m029.historical_catalog(current)) == 341
    assert len(m028.historical_catalog(current)) == 338
    assert len(m027.historical_catalog(current)) == 337
    assert len(m026.historical_catalog(current)) == 336
    assert len(m025.historical_catalog(current)) == 335
    assert len(m024.historical_catalog(current)) == 334
    assert len(m023.historical_catalog(current)) == 333
    assert len(m022.historical_catalog(current)) == 332
    assert len(m021.historical_catalog(current)) == 331
    assert len(m020.historical_catalog(current)) == 330
    assert len(m019.historical_catalog(current)) == 328
    assert len(m018.historical_catalog(current)) == 326
    assert len(m017.historical_catalog(current)) == 323
    assert len(m016.historical_catalog(current)) == 322
    assert len(m015.historical_catalog(current)) == 320
    assert len(m014.historical_catalog(current)) == 319
    assert len(m013.historical_catalog(current)) == 318
    assert len(m012.historical_catalog(current)) == 314
    assert len(m011.historical_catalog(current)) == 313
    assert len(m010.historical_catalog(current)) == 310
    assert len(m009.historical_catalog(current)) == 302
    assert len(p050.historical_catalog(current)) == 301
    assert len(m008.historical_catalog(current)) == 300
    assert len(m007.historical_catalog(current)) == 298
    assert len(m006.historical_catalog(current)) == 297
    assert len(p049.historical_catalog(current)) == 296
    assert len(a008.historical_catalog(current)) == 295
    assert len(r001.historical_catalog(current)) == 293
    assert len(v007.historical_catalog(current)) == 289
    assert len(p047.historical_catalog(current)) == 288
    assert len(a007.historical_catalog(current)) == 287
    assert len(v046.historical_catalog(current)) == 286
    assert len(v006.historical_catalog(current)) == 283
    assert len(sec5.historical_catalog(current)) == 281
    assert len(perf45.historical_catalog(current)) == 280
    assert len(sec4.historical_catalog(current)) == 278
    assert len(vf5.historical_catalog(current)) == 275
    assert len(sec3.historical_catalog(current)) == 273
    assert len(cpp.historical_catalog(current)) == 272
    assert len(adopt6.historical_catalog(current)) == 271
    assert len(ev12.historical_catalog(current)) == 270
    assert len(perf43.historical_catalog(current)) == 269
    assert len(gov5.historical_catalog(current)) == 268
    assert len(adopt5.historical_catalog(current)) == 267
    assert len(gov4.historical_catalog(current)) == 266
    assert len(ml8.historical_catalog(current)) == 265
    assert len(pod2.historical_catalog(current)) == 264
    assert len(ml9.historical_catalog(current)) == 263
    assert len(lpka.historical_catalog(current)) == 262
    assert len(lpi.historical_catalog(current)) == 261
    assert len(lkg.historical_catalog(current)) == 260
    assert len(pks.historical_catalog(current)) == 259
    assert len(rrv.historical_catalog(current)) == 258
    assert len(pod.historical_catalog(current)) == 257
    assert len(evs.historical_catalog(current)) == 256
    assert len(e9.historical_catalog(current)) == 255
    assert len(ccomp.historical_catalog(current)) == 254
    assert len(i6v4.historical_catalog(current)) == 253
    assert len(dcap.historical_catalog(current)) == 252
    assert len(np5.historical_catalog(current)) == 251
    assert len(lrp.historical_catalog(current)) == 250
    assert len(wpa3.historical_catalog(current)) == 249
    assert len(cfp3.historical_catalog(current)) == 248
    assert len(sol.historical_catalog(current)) == 247
    assert len(mx6.historical_catalog(current)) == 246
    assert len(np4.historical_catalog(current)) == 245
    assert len(tcv1.historical_catalog(current)) == 244
    assert len(wpa2.historical_catalog(current)) == 243
    assert len(la2.historical_catalog(current)) == 242
    assert len(i5v4.historical_catalog(current)) == 241
    assert len(cdh.historical_catalog(current)) == 240
    assert len(cfp2.historical_catalog(current)) == 239
    assert len(smx.historical_catalog(current)) == 238
    assert len(phr.historical_catalog(current)) == 237
    assert len(sv4.historical_catalog(current)) == 236
    assert len(hs43.historical_catalog(current)) == 235
    assert len(rav3.historical_catalog(current)) == 234
    assert len(deadlines.historical_catalog(current)) == 233
    assert len(events.historical_catalog(current)) == 232
    assert len(filters.historical_catalog(current)) == 231
    assert len(loop.historical_catalog(current)) == 230
    assert len(manifest.historical_catalog(current)) == 229
    assert len(ledger.historical_catalog(current)) == 228
    assert len(adoption.historical_catalog(current)) == 227
    assert len(amendment.historical_catalog(current)) == 226
    assert len(bprofile.historical_catalog(current)) == 225
    assert len(mprofile.historical_catalog(current)) == 224
    assert len(eprofile.historical_catalog(current)) == 223
    assert len(lprofile.historical_catalog(current)) == 222
    assert len(fprofile.historical_catalog(current)) == 221
    assert len(oprofile.historical_catalog(current)) == 220
    assert len(uprofile.historical_catalog(current)) == 219
    assert len(jprofile.historical_catalog(current)) == 218
    assert len(kprofile.historical_catalog(current)) == 217
    assert len(tprofile.historical_catalog(current)) == 216
    assert len(zprofile.historical_catalog(current)) == 215
    assert len(yprofile.historical_catalog(current)) == 214
    assert len(xprofile.historical_catalog(current)) == 213
    assert len(pprofile.historical_catalog(current)) == 212
    assert len(aprofile.historical_catalog(current)) == 211
    assert len(vprofile.historical_catalog(current)) == 210
    assert len(cprofile.historical_catalog(current)) == 209
    assert len(qprofile.historical_catalog(current)) == 208
    assert len(hprofile.historical_catalog(current)) == 207
    assert len(dprofile.historical_catalog(current)) == 206
    assert len(sprofile.historical_catalog(current)) == 205
    assert len(wprofile.historical_catalog(current)) == 204
    assert len(rprofile.historical_catalog(current)) == 203
    assert len(gprofile.historical_catalog(current)) == 202
    assert len(iprofile.historical_catalog(current)) == 201
    assert len(nprofile.historical_catalog(current)) == 200
    assert len(resolution.historical_catalog(current)) == 199
    assert len(account.historical_catalog(current)) == 198
    assert len(canary.historical_catalog(current)) == 197
    assert len(isolated.historical_catalog(current)) == 196
    assert len(portable.historical_catalog(current)) == 195
    assert len(proof.historical_catalog(current)) == 194
    assert len(recheck.historical_catalog(current)) == 193
    assert len(verifier.historical_catalog(current)) == 192
    assert len(linux.historical_catalog(current)) == 191
    assert len(performance.historical_catalog(current)) == 190
    assert len(runner.historical_catalog(current)) == 189
    assert len(roadmap.historical_catalog(current)) == 188
    for name, expected in profile.authority()["baselinePackets"].items():
        assert profile.digest(profile.regular_bytes("task-packets/" + name + ".yaml")) == expected
    for path, rule in profile._PROJECTION_RULES.items():
        raw = profile.successor.historical_bytes(path, profile.regular_bytes(path))
        assert profile.digest(raw) == rule["afterSha256"]
        before = profile.historical_bytes(path, raw)
        assert profile.digest(before) == rule["beforeSha256"]
        assert profile.historical_bytes(path, before) == before


@pytest.mark.parametrize("fault", ["missing_new", "missing_old", "extra", "new_payload", "old_payload", "projected"])
def test_catalog_refuses_all_packet_substitution_and_loss(fault):
    current = deepcopy(layer_packets())
    if fault == "missing_new":
        current.pop(profile.NEW_PACKET)
    elif fault == "missing_old":
        current.pop("MET-RUNNER-001")
    elif fault == "extra":
        current["UNREVIEWED-001"] = {}
    elif fault == "projected":
        current = profile.historical_catalog(deepcopy(packets()))
    else:
        name = profile.NEW_PACKET if fault == "new_payload" else "MET-001"
        current[name]["objective"] += " unreviewed"
    with pytest.raises(ValueError):
        profile.validate_packet_payloads(current)


def test_every_predecessor_payload_is_checked_without_a_verdict_cache():
    current = layer_packets()
    profile.validate_packet_payloads(current)
    for name in sorted(profile.authority()["baselinePackets"]):
        original = current[name]
        current[name] = dict(original, objective=original["objective"] + " unreviewed")
        with pytest.raises(ValueError, match="changed packet payload"):
            profile.validate_packet_payloads(current)
        current[name] = original


def test_acceptance_retains_every_inherited_command_and_wrapper():
    current = packets()
    packet, predecessor = current[profile.NEW_PACKET], current[profile.PREVIOUS_PACKET]
    commands = packet["offlineAcceptanceCommands"]
    assert len(commands) == 64 and commands == predecessor["offlineAcceptanceCommands"]
    assert not any(profile.VALIDATOR_PATH in argv for argv in commands)
    assert commands[-2][-3:] == ["tests", "ci/test_offline_runner.py", "ci/test_warm_snapshot.py"]
    assert packet["offlineExecution"] == predecessor["offlineExecution"]
    assert packet["sourceReuse"] == packet["prefetchCommands"] == []
    assert "liveCampaignExecution" not in packet


def test_exact_inverse_and_forward_test_round_trip_across_layers():
    path = changed_test()
    current = profile.regular_bytes(path)
    before = profile.historical_bytes(path, current)
    assert before != current
    assert profile.historical_test_bytes(current) == before
    assert profile.current_test_bytes(before) == current
    assert profile.current_test_bytes(before + b" ") == before + b" "
    m036_before = m036.historical_bytes(path, current)
    assert m036.current_test_bytes(m036_before) == current
    m035_before = m035.historical_bytes(path, current)
    assert m035.current_test_bytes(m035_before) == current
    m034_before = m034.historical_bytes(path, current)
    assert m034.current_test_bytes(m034_before) == current
    m033_before = m033.historical_bytes(path, current)
    assert m033.current_test_bytes(m033_before) == current
    m032_before = m032.historical_bytes(path, current)
    assert m032.current_test_bytes(m032_before) == current
    m031_before = m031.historical_bytes(path, current)
    assert m031.current_test_bytes(m031_before) == current
    m030_before = m030.historical_bytes(path, current)
    assert m030.current_test_bytes(m030_before) == current
    m029_before = m029.historical_bytes(path, current)
    assert m029.current_test_bytes(m029_before) == current
    m028_before = m028.historical_bytes(path, current)
    assert m028.current_test_bytes(m028_before) == current
    m027_before = m027.historical_bytes(path, current)
    assert m027.current_test_bytes(m027_before) == current
    m026_before = m026.historical_bytes(path, current)
    assert m026.current_test_bytes(m026_before) == current
    m025_before = m025.historical_bytes(path, current)
    assert m025.current_test_bytes(m025_before) == current
    m024_before = m024.historical_bytes(path, current)
    assert m024.current_test_bytes(m024_before) == current
    m023_before = m023.historical_bytes(path, current)
    assert m023.current_test_bytes(m023_before) == current
    m022_before = m022.historical_bytes(path, current)
    assert m022.current_test_bytes(m022_before) == current
    m021_before = m021.historical_bytes(path, current)
    assert m021.current_test_bytes(m021_before) == current
    m020_before = m020.historical_bytes(path, current)
    assert m020.current_test_bytes(m020_before) == current
    m019_before = m019.historical_bytes(path, current)
    assert m019.current_test_bytes(m019_before) == current
    m018_before = m018.historical_bytes(path, current)
    assert m018.current_test_bytes(m018_before) == current
    m017_before = m017.historical_bytes(path, current)
    assert m017.current_test_bytes(m017_before) == current
    m016_before = m016.historical_bytes(path, current)
    assert m016.current_test_bytes(m016_before) == current
    m015_before = m015.historical_bytes(path, current)
    assert m015.current_test_bytes(m015_before) == current
    m014_before = m014.historical_bytes(path, current)
    assert m014.current_test_bytes(m014_before) == current
    m013_before = m013.historical_bytes(path, current)
    assert m013.current_test_bytes(m013_before) == current
    m012_before = m012.historical_bytes(path, current)
    assert m012.current_test_bytes(m012_before) == current
    m011_before = m011.historical_bytes(path, current)
    assert m011.current_test_bytes(m011_before) == current
    m010_before = m010.historical_bytes(path, current)
    assert m010.current_test_bytes(m010_before) == current
    m009_before = m009.historical_bytes(path, current)
    assert m009.current_test_bytes(m009_before) == current
    p050_before = p050.historical_bytes(path, current)
    assert p050.current_test_bytes(p050_before) == current
    m008_before = m008.historical_bytes(path, current)
    assert m008.current_test_bytes(m008_before) == current
    m007_before = m007.historical_bytes(path, current)
    assert m007.current_test_bytes(m007_before) == current
    m006_before = m006.historical_bytes(path, current)
    assert m006.current_test_bytes(m006_before) == current
    p049_before = p049.historical_bytes(path, current)
    assert p049.current_test_bytes(p049_before) == current
    a008_before = a008.historical_bytes(path, current)
    assert a008.current_test_bytes(a008_before) == current
    r001_before = r001.historical_bytes(path, current)
    assert r001.current_test_bytes(r001_before) == current
    v007_before = v007.historical_bytes(path, current)
    assert v007.current_test_bytes(v007_before) == current
    p047_before = p047.historical_bytes(path, current)
    assert p047.current_test_bytes(p047_before) == current
    a007_before = a007.historical_bytes(path, current)
    assert a007.current_test_bytes(a007_before) == current
    v046_before = v046.historical_bytes(path, current)
    assert v046.current_test_bytes(v046_before) == current
    v006_before = v006.historical_bytes(path, current)
    assert v006.current_test_bytes(v006_before) == current
    sec5_before = sec5.historical_bytes(path, current)
    assert sec5.current_test_bytes(sec5_before) == current
    perf45_before = perf45.historical_bytes(path, current)
    assert perf45.current_test_bytes(perf45_before) == current
    sec4_before = sec4.historical_bytes(path, current)
    assert sec4.current_test_bytes(sec4_before) == current
    vf5_before = vf5.historical_bytes(path, current)
    assert vf5.current_test_bytes(vf5_before) == current
    sec3_before = sec3.historical_bytes(path, current)
    assert sec3.current_test_bytes(sec3_before) == current
    cpp_before = cpp.historical_bytes(path, current)
    assert cpp.current_test_bytes(cpp_before) == current
    adopt6_before = adopt6.historical_bytes(path, current)
    assert adopt6.current_test_bytes(adopt6_before) == current
    ev12_before = ev12.historical_bytes(path, current)
    assert ev12.current_test_bytes(ev12_before) == current
    perf43_before = perf43.historical_bytes(path, current)
    assert perf43.current_test_bytes(perf43_before) == current
    gov5_before = gov5.historical_bytes(path, current)
    assert gov5.current_test_bytes(gov5_before) == current
    adopt5_before = adopt5.historical_bytes(path, current)
    assert adopt5.current_test_bytes(adopt5_before) == current
    gov4_before = gov4.historical_bytes(path, current)
    assert gov4.current_test_bytes(gov4_before) == current
    ml8_before = ml8.historical_bytes(path, current)
    assert ml8.current_test_bytes(ml8_before) == current
    pod2_before = pod2.historical_bytes(path, current)
    assert pod2.current_test_bytes(pod2_before) == current
    ml9_before = ml9.historical_bytes(path, current)
    assert ml9.current_test_bytes(ml9_before) == current
    lpka_before = lpka.historical_bytes(path, current)
    assert lpka.current_test_bytes(lpka_before) == current
    lpi_before = lpi.historical_bytes(path, current)
    assert lpi.current_test_bytes(lpi_before) == current
    lkg_before = lkg.historical_bytes(path, current)
    assert lkg.current_test_bytes(lkg_before) == current
    pks_before = pks.historical_bytes(path, current)
    assert pks.current_test_bytes(pks_before) == current
    rrv_before = rrv.historical_bytes(path, current)
    assert rrv.current_test_bytes(rrv_before) == current
    pod_before = pod.historical_bytes(path, current)
    assert pod.current_test_bytes(pod_before) == current
    evs_before = evs.historical_bytes(path, current)
    assert evs.current_test_bytes(evs_before) == current
    e9_before = e9.historical_bytes(path, current)
    assert e9.current_test_bytes(e9_before) == current
    ccomp_before = ccomp.historical_bytes(path, current)
    assert ccomp.current_test_bytes(ccomp_before) == current
    i6v4_before = i6v4.historical_bytes(path, current)
    assert i6v4.current_test_bytes(i6v4_before) == current
    dcap_before = dcap.historical_bytes(path, current)
    assert dcap.current_test_bytes(dcap_before) == current
    np5_before = np5.historical_bytes(path, current)
    assert np5.current_test_bytes(np5_before) == current
    lrp_before = lrp.historical_bytes(path, current)
    assert lrp.current_test_bytes(lrp_before) == current
    wpa3_before = wpa3.historical_bytes(path, current)
    assert wpa3.current_test_bytes(wpa3_before) == current
    cfp3_before = cfp3.historical_bytes(path, current)
    assert cfp3.current_test_bytes(cfp3_before) == current
    sol_before = sol.historical_bytes(path, current)
    assert sol.current_test_bytes(sol_before) == current
    mx6_before = mx6.historical_bytes(path, current)
    assert mx6.current_test_bytes(mx6_before) == current
    np4_before = np4.historical_bytes(path, current)
    assert np4.current_test_bytes(np4_before) == current
    tcv1_before = tcv1.historical_bytes(path, current)
    assert tcv1.current_test_bytes(tcv1_before) == current
    wpa2_before = wpa2.historical_bytes(path, current)
    assert wpa2.current_test_bytes(wpa2_before) == current
    la2_before = la2.historical_bytes(path, current)
    assert la2.current_test_bytes(la2_before) == current
    i5v4_before = i5v4.historical_bytes(path, current)
    assert i5v4.current_test_bytes(i5v4_before) == current
    cdh_before = cdh.historical_bytes(path, current)
    assert cdh.current_test_bytes(cdh_before) == current
    cfp2_before = cfp2.historical_bytes(path, current)
    assert cfp2.current_test_bytes(cfp2_before) == current
    smx_before = smx.historical_bytes(path, current)
    assert smx.current_test_bytes(smx_before) == current
    phr_before = phr.historical_bytes(path, current)
    assert phr.current_test_bytes(phr_before) == current
    sv4_before = sv4.historical_bytes(path, current)
    assert sv4.current_test_bytes(sv4_before) == current
    hs43_before = hs43.historical_bytes(path, current)
    assert hs43.current_test_bytes(hs43_before) == current
    rav3_before = rav3.historical_bytes(path, current)
    assert rav3.current_test_bytes(rav3_before) == current
    deadlines_before = deadlines.historical_bytes(path, current)
    assert deadlines.current_test_bytes(deadlines_before) == current
    events_before = events.historical_bytes(path, current)
    assert events.current_test_bytes(events_before) == current
    filters_before = filters.historical_bytes(path, current)
    assert filters.current_test_bytes(filters_before) == current
    loop_before = loop.historical_bytes(path, current)
    assert loop.current_test_bytes(loop_before) == current
    manifest_before = manifest.historical_bytes(path, current)
    assert manifest.current_test_bytes(manifest_before) == current
    ledger_before = ledger.historical_bytes(path, current)
    assert ledger.current_test_bytes(ledger_before) == current
    adoption_before = adoption.historical_bytes(path, current)
    assert adoption.current_test_bytes(adoption_before) == current
    amendment_before = amendment.historical_bytes(path, current)
    assert amendment.current_test_bytes(amendment_before) == current
    bprofile_before = bprofile.historical_bytes(path, current)
    assert bprofile.current_test_bytes(bprofile_before) == current
    mprofile_before = mprofile.historical_bytes(path, current)
    assert mprofile.current_test_bytes(mprofile_before) == current
    eprofile_before = eprofile.historical_bytes(path, current)
    assert eprofile.current_test_bytes(eprofile_before) == current
    lprofile_before = lprofile.historical_bytes(path, current)
    assert lprofile.current_test_bytes(lprofile_before) == current
    fprofile_before = fprofile.historical_bytes(path, current)
    assert fprofile.current_test_bytes(fprofile_before) == current
    oprofile_before = oprofile.historical_bytes(path, current)
    assert oprofile.current_test_bytes(oprofile_before) == current
    uprofile_before = uprofile.historical_bytes(path, current)
    assert uprofile.current_test_bytes(uprofile_before) == current
    jprofile_before = jprofile.historical_bytes(path, current)
    assert jprofile.current_test_bytes(jprofile_before) == current
    kprofile_before = kprofile.historical_bytes(path, current)
    assert kprofile.current_test_bytes(kprofile_before) == current
    tprofile_before = tprofile.historical_bytes(path, current)
    assert tprofile.current_test_bytes(tprofile_before) == current
    zprofile_before = zprofile.historical_bytes(path, current)
    assert zprofile.current_test_bytes(zprofile_before) == current
    yprofile_before = yprofile.historical_bytes(path, current)
    assert yprofile.current_test_bytes(yprofile_before) == current
    xprofile_before = xprofile.historical_bytes(path, current)
    assert xprofile.current_test_bytes(xprofile_before) == current
    pprofile_before = pprofile.historical_bytes(path, current)
    assert pprofile.current_test_bytes(pprofile_before) == current
    aprofile_before = aprofile.historical_bytes(path, current)
    assert aprofile.current_test_bytes(aprofile_before) == current
    vprofile_before = vprofile.historical_bytes(path, current)
    assert vprofile.current_test_bytes(vprofile_before) == current
    cprofile_before = cprofile.historical_bytes(path, current)
    assert cprofile.current_test_bytes(cprofile_before) == current
    qprofile_before = qprofile.historical_bytes(path, current)
    assert qprofile.current_test_bytes(qprofile_before) == current
    hprofile_before = hprofile.historical_bytes(path, current)
    assert hprofile.current_test_bytes(hprofile_before) == current
    dprofile_before = dprofile.historical_bytes(path, current)
    assert dprofile.current_test_bytes(dprofile_before) == current
    sprofile_before = sprofile.historical_bytes(path, current)
    assert sprofile.current_test_bytes(sprofile_before) == current
    wprofile_before = wprofile.historical_bytes(path, current)
    assert wprofile.current_test_bytes(wprofile_before) == current
    rprofile_before = rprofile.historical_bytes(path, current)
    assert rprofile.current_test_bytes(rprofile_before) == current
    gprofile_before = gprofile.historical_bytes(path, current)
    assert gprofile.current_test_bytes(gprofile_before) == current
    iprofile_before = iprofile.historical_bytes(path, current)
    assert iprofile.current_test_bytes(iprofile_before) == current
    nprofile_before = nprofile.historical_bytes(path, current)
    assert nprofile.current_test_bytes(nprofile_before) == current
    resolution_before = resolution.historical_bytes(path, current)
    assert resolution.current_test_bytes(resolution_before) == current
    account_before = account.historical_bytes(path, current)
    assert account.current_test_bytes(account_before) == current
    canary_before = canary.historical_bytes(path, current)
    assert canary.current_test_bytes(canary_before) == current
    isolated_before = isolated.historical_bytes(path, current)
    assert isolated.current_test_bytes(isolated_before) == current
    portable_before = portable.historical_bytes(path, current)
    assert portable.current_test_bytes(portable_before) == current
    proof_before = proof.historical_bytes(path, current)
    assert proof.current_test_bytes(proof_before) == current
    recheck_before = recheck.historical_bytes(path, current)
    assert recheck.current_test_bytes(recheck_before) == current
    verifier_before = verifier.historical_bytes(path, current)
    assert verifier.current_test_bytes(verifier_before) == current
    linux_before = linux.historical_bytes(path, current)
    assert linux.current_test_bytes(linux_before) == current
    performance_before = performance.historical_bytes(path, current)
    assert performance.current_test_bytes(performance_before) == current
    runner_before = runner.historical_bytes(path, current)
    assert runner.current_test_bytes(runner_before) == current
    roadmap_before = roadmap.historical_bytes(path, current)
    assert roadmap.current_test_bytes(roadmap_before) == current
    with pytest.raises(ValueError, match="unreviewed current source"):
        profile.historical_bytes(path, current + b" ")


@pytest.mark.parametrize("route", ["authority", "changed", "old_bytes", "unchanged", "historical_test", "current_test", "catalog", "payloads", "m036_old", "m035_old", "m034_old", "m033_old", "m032_old", "m031_old", "m030_old", "m029_old", "m028_old", "m027_old", "m026_old", "m025_old", "m024_old", "m023_old", "m022_old", "m021_old", "m020_old", "m019_old", "m018_old", "m017_old", "m016_old", "m015_old", "m014_old", "m013_old", "m012_old", "m011_old", "m010_old", "m009_old", "p050_old", "m008_old", "m007_old", "m006_old", "p049_old", "a008_old", "r001_old", "v007_old", "p047_old", "a007_old", "v046_old", "v006_old", "sec5_old", "perf45_old", "sec4_old", "vf5_old", "sec3_old", "cpp_old", "adopt6_old", "ev12_old", "perf43_old", "gov5_old", "adopt5_old", "gov4_old", "ml8_old", "pod2_old", "ml9_old", "lpka_old", "lpi_old", "lkg_old", "pks_old", "rrv_old", "pod_old", "evs_old", "e9_old", "ccomp_old", "i6v4_old", "dcap_old", "np5_old", "lrp_old", "wpa3_old", "cfp3_old", "sol_old", "mx6_old", "np4_old", "tcv1_old", "wpa2_old", "la2_old", "i5v4_old", "cdh_old", "cfp2_old", "smx_old", "phr_old", "sv4_old", "hs43_old", "rav3_old", "deadlines_old", "events_old", "filters_old", "loop_old", "manifest_old", "ledger_old", "adoption_old", "amendment_old", "bprofile_old", "mprofile_old", "eprofile_old", "lprofile_old", "fprofile_old", "oprofile_old", "uprofile_old", "jprofile_old", "kprofile_old", "tprofile_old", "zprofile_old", "yprofile_old", "xprofile_old", "pprofile_old", "aprofile_old", "vprofile_old", "cprofile_old", "qprofile_old", "hprofile_old", "dprofile_old", "sprofile_old", "wprofile_old", "rprofile_old", "gprofile_old", "iprofile_old", "nprofile_old", "resolution_old", "account_old", "canary_old", "isolated_old", "portable_old", "proof_old", "recheck_old", "verifier_old", "linux_old", "performance_old", "runner_old", "roadmap_old"])
def test_newest_authority_is_freshly_checked_on_every_route(monkeypatch, route):
    path = changed_test()
    raw = profile.regular_bytes(path)
    before = profile.historical_bytes(path, raw) if route in ("current_test", "old_bytes") else None
    current_packets = packets() if route == "catalog" else None
    layer = layer_packets() if route == "payloads" else None
    master_raw = roadmap.regular_bytes(roadmap.MASTER_PATH)
    old_m036 = m036.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m036_old" else None
    old_m035 = m035.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m035_old" else None
    old_m034 = m034.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m034_old" else None
    old_m033 = m033.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m033_old" else None
    old_m032 = m032.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m032_old" else None
    old_m031 = m031.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m031_old" else None
    old_m030 = m030.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m030_old" else None
    old_m029 = m029.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m029_old" else None
    old_m028 = m028.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m028_old" else None
    old_m027 = m027.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m027_old" else None
    old_m026 = m026.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m026_old" else None
    old_m025 = m025.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m025_old" else None
    old_m024 = m024.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m024_old" else None
    old_m023 = m023.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m023_old" else None
    old_m022 = m022.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m022_old" else None
    old_m021 = m021.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m021_old" else None
    old_m020 = m020.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m020_old" else None
    old_m019 = m019.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m019_old" else None
    old_m018 = m018.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m018_old" else None
    old_m017 = m017.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m017_old" else None
    old_m016 = m016.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m016_old" else None
    old_m015 = m015.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m015_old" else None
    old_m014 = m014.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m014_old" else None
    old_m013 = m013.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m013_old" else None
    old_m012 = m012.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m012_old" else None
    old_m011 = m011.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m011_old" else None
    old_m010 = m010.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m010_old" else None
    old_m009 = m009.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m009_old" else None
    old_p050 = p050.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "p050_old" else None
    old_m008 = m008.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m008_old" else None
    old_m007 = m007.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m007_old" else None
    old_m006 = m006.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "m006_old" else None
    old_p049 = p049.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "p049_old" else None
    old_a008 = a008.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "a008_old" else None
    old_r001 = r001.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "r001_old" else None
    old_v007 = v007.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "v007_old" else None
    old_p047 = p047.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "p047_old" else None
    old_a007 = a007.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "a007_old" else None
    old_v046 = v046.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "v046_old" else None
    old_v006 = v006.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "v006_old" else None
    old_sec5 = sec5.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "sec5_old" else None
    old_perf45 = perf45.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "perf45_old" else None
    old_sec4 = sec4.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "sec4_old" else None
    old_vf5 = vf5.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "vf5_old" else None
    old_sec3 = sec3.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "sec3_old" else None
    old_cpp = cpp.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "cpp_old" else None
    old_adopt6 = adopt6.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "adopt6_old" else None
    old_ev12 = ev12.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "ev12_old" else None
    old_perf43 = perf43.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "perf43_old" else None
    old_gov5 = gov5.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "gov5_old" else None
    old_adopt5 = adopt5.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "adopt5_old" else None
    old_gov4 = gov4.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "gov4_old" else None
    old_ml8 = ml8.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "ml8_old" else None
    old_pod2 = pod2.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "pod2_old" else None
    old_ml9 = ml9.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "ml9_old" else None
    old_lpka = lpka.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "lpka_old" else None
    old_lpi = lpi.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "lpi_old" else None
    old_lkg = lkg.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "lkg_old" else None
    old_pks = pks.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "pks_old" else None
    old_rrv = rrv.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "rrv_old" else None
    old_pod = pod.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "pod_old" else None
    old_evs = evs.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "evs_old" else None
    old_e9 = e9.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "e9_old" else None
    old_ccomp = ccomp.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "ccomp_old" else None
    old_i6v4 = i6v4.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "i6v4_old" else None
    old_dcap = dcap.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "dcap_old" else None
    old_np5 = np5.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "np5_old" else None
    old_lrp = lrp.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "lrp_old" else None
    old_wpa3 = wpa3.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "wpa3_old" else None
    old_cfp3 = cfp3.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "cfp3_old" else None
    old_sol = sol.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "sol_old" else None
    old_mx6 = mx6.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "mx6_old" else None
    old_np4 = np4.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "np4_old" else None
    old_tcv1 = tcv1.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "tcv1_old" else None
    old_wpa2 = wpa2.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "wpa2_old" else None
    old_la2 = la2.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "la2_old" else None
    old_i5v4 = i5v4.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "i5v4_old" else None
    old_cdh = cdh.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "cdh_old" else None
    old_cfp2 = cfp2.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "cfp2_old" else None
    old_smx = smx.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "smx_old" else None
    old_phr = phr.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "phr_old" else None
    old_sv4 = sv4.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "sv4_old" else None
    old_hs43 = hs43.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "hs43_old" else None
    old_rav3 = rav3.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "rav3_old" else None
    old_deadlines = deadlines.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "deadlines_old" else None
    old_events = events.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "events_old" else None
    old_filters = filters.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "filters_old" else None
    old_loop = loop.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "loop_old" else None
    old_manifest = manifest.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "manifest_old" else None
    old_ledger = ledger.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "ledger_old" else None
    old_adoption = adoption.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "adoption_old" else None
    old_amendment = amendment.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "amendment_old" else None
    old_bprofile = bprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "bprofile_old" else None
    old_mprofile = mprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "mprofile_old" else None
    old_eprofile = eprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "eprofile_old" else None
    old_lprofile = lprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "lprofile_old" else None
    old_fprofile = fprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "fprofile_old" else None
    old_oprofile = oprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "oprofile_old" else None
    old_uprofile = uprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "uprofile_old" else None
    old_jprofile = jprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "jprofile_old" else None
    old_kprofile = kprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "kprofile_old" else None
    old_tprofile = tprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "tprofile_old" else None
    old_zprofile = zprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "zprofile_old" else None
    old_yprofile = yprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "yprofile_old" else None
    old_xprofile = xprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "xprofile_old" else None
    old_pprofile = pprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "pprofile_old" else None
    old_aprofile = aprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "aprofile_old" else None
    old_vprofile = vprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "vprofile_old" else None
    old_cprofile = cprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "cprofile_old" else None
    old_qprofile = qprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "qprofile_old" else None
    old_hprofile = hprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "hprofile_old" else None
    old_dprofile = dprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "dprofile_old" else None
    old_sprofile = sprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "sprofile_old" else None
    old_wprofile = wprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "wprofile_old" else None
    old_rprofile = rprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "rprofile_old" else None
    old_gprofile = gprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "gprofile_old" else None
    old_iprofile = iprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "iprofile_old" else None
    old_nprofile = nprofile.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "nprofile_old" else None
    old_resolution = resolution.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "resolution_old" else None
    old_account = account.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "account_old" else None
    old_canary = canary.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "canary_old" else None
    old_isolated = isolated.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "isolated_old" else None
    old_portable = portable.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "portable_old" else None
    old_proof = proof.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "proof_old" else None
    old_recheck = recheck.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "recheck_old" else None
    old_verifier = verifier.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "verifier_old" else None
    old_linux = linux.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "linux_old" else None
    old_performance = performance.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "performance_old" else None
    old_runner = runner.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "runner_old" else None
    old_roadmap = roadmap.historical_bytes(roadmap.MASTER_PATH, roadmap.regular_bytes(roadmap.MASTER_PATH)) if route == "roadmap_old" else None
    calls = {
        "authority": profile.authority,
        "changed": lambda: profile.historical_bytes(path, raw),
        "old_bytes": lambda: profile.historical_bytes(path, before),
        "unchanged": lambda: profile.historical_bytes("architecture/repositories.yaml", b"unrelated"),
        "historical_test": lambda: profile.historical_test_bytes(raw),
        "current_test": lambda: profile.current_test_bytes(before),
        "catalog": lambda: profile.historical_catalog(current_packets),
        "payloads": lambda: profile.validate_packet_payloads(layer),
        "m036_old": lambda: m036.historical_bytes(roadmap.MASTER_PATH, old_m036),
        "m035_old": lambda: m035.historical_bytes(roadmap.MASTER_PATH, old_m035),
        "m034_old": lambda: m034.historical_bytes(roadmap.MASTER_PATH, old_m034),
        "m033_old": lambda: m033.historical_bytes(roadmap.MASTER_PATH, old_m033),
        "m032_old": lambda: m032.historical_bytes(roadmap.MASTER_PATH, old_m032),
        "m031_old": lambda: m031.historical_bytes(roadmap.MASTER_PATH, old_m031),
        "m030_old": lambda: m030.historical_bytes(roadmap.MASTER_PATH, old_m030),
        "m029_old": lambda: m029.historical_bytes(roadmap.MASTER_PATH, old_m029),
        "m028_old": lambda: m028.historical_bytes(roadmap.MASTER_PATH, old_m028),
        "m027_old": lambda: m027.historical_bytes(roadmap.MASTER_PATH, old_m027),
        "m026_old": lambda: m026.historical_bytes(roadmap.MASTER_PATH, old_m026),
        "m025_old": lambda: m025.historical_bytes(roadmap.MASTER_PATH, old_m025),
        "m024_old": lambda: m024.historical_bytes(roadmap.MASTER_PATH, old_m024),
        "m023_old": lambda: m023.historical_bytes(roadmap.MASTER_PATH, old_m023),
        "m022_old": lambda: m022.historical_bytes(roadmap.MASTER_PATH, old_m022),
        "m021_old": lambda: m021.historical_bytes(roadmap.MASTER_PATH, old_m021),
        "m020_old": lambda: m020.historical_bytes(roadmap.MASTER_PATH, old_m020),
        "m019_old": lambda: m019.historical_bytes(roadmap.MASTER_PATH, old_m019),
        "m018_old": lambda: m018.historical_bytes(roadmap.MASTER_PATH, old_m018),
        "m017_old": lambda: m017.historical_bytes(roadmap.MASTER_PATH, old_m017),
        "m016_old": lambda: m016.historical_bytes(roadmap.MASTER_PATH, old_m016),
        "m015_old": lambda: m015.historical_bytes(roadmap.MASTER_PATH, old_m015),
        "m014_old": lambda: m014.historical_bytes(roadmap.MASTER_PATH, old_m014),
        "m013_old": lambda: m013.historical_bytes(roadmap.MASTER_PATH, old_m013),
        "m012_old": lambda: m012.historical_bytes(roadmap.MASTER_PATH, old_m012),
        "m011_old": lambda: m011.historical_bytes(roadmap.MASTER_PATH, old_m011),
        "m010_old": lambda: m010.historical_bytes(roadmap.MASTER_PATH, old_m010),
        "m009_old": lambda: m009.historical_bytes(roadmap.MASTER_PATH, old_m009),
        "p050_old": lambda: p050.historical_bytes(roadmap.MASTER_PATH, old_p050),
        "m008_old": lambda: m008.historical_bytes(roadmap.MASTER_PATH, old_m008),
        "m007_old": lambda: m007.historical_bytes(roadmap.MASTER_PATH, old_m007),
        "m006_old": lambda: m006.historical_bytes(roadmap.MASTER_PATH, old_m006),
        "p049_old": lambda: p049.historical_bytes(roadmap.MASTER_PATH, old_p049),
        "a008_old": lambda: a008.historical_bytes(roadmap.MASTER_PATH, old_a008),
        "r001_old": lambda: r001.historical_bytes(roadmap.MASTER_PATH, old_r001),
        "v007_old": lambda: v007.historical_bytes(roadmap.MASTER_PATH, old_v007),
        "p047_old": lambda: p047.historical_bytes(roadmap.MASTER_PATH, old_p047),
        "a007_old": lambda: a007.historical_bytes(roadmap.MASTER_PATH, old_a007),
        "v046_old": lambda: v046.historical_bytes(roadmap.MASTER_PATH, old_v046),
        "v006_old": lambda: v006.historical_bytes(roadmap.MASTER_PATH, old_v006),
        "sec5_old": lambda: sec5.historical_bytes(roadmap.MASTER_PATH, old_sec5),
        "perf45_old": lambda: perf45.historical_bytes(roadmap.MASTER_PATH, old_perf45),
        "sec4_old": lambda: sec4.historical_bytes(roadmap.MASTER_PATH, old_sec4),
        "vf5_old": lambda: vf5.historical_bytes(roadmap.MASTER_PATH, old_vf5),
        "sec3_old": lambda: sec3.historical_bytes(roadmap.MASTER_PATH, old_sec3),
        "cpp_old": lambda: cpp.historical_bytes(roadmap.MASTER_PATH, old_cpp),
        "adopt6_old": lambda: adopt6.historical_bytes(roadmap.MASTER_PATH, old_adopt6),
        "ev12_old": lambda: ev12.historical_bytes(roadmap.MASTER_PATH, old_ev12),
        "perf43_old": lambda: perf43.historical_bytes(roadmap.MASTER_PATH, old_perf43),
        "gov5_old": lambda: gov5.historical_bytes(roadmap.MASTER_PATH, old_gov5),
        "adopt5_old": lambda: adopt5.historical_bytes(roadmap.MASTER_PATH, old_adopt5),
        "gov4_old": lambda: gov4.historical_bytes(roadmap.MASTER_PATH, old_gov4),
        "ml8_old": lambda: ml8.historical_bytes(roadmap.MASTER_PATH, old_ml8),
        "pod2_old": lambda: pod2.historical_bytes(roadmap.MASTER_PATH, old_pod2),
        "ml9_old": lambda: ml9.historical_bytes(roadmap.MASTER_PATH, old_ml9),
        "lpka_old": lambda: lpka.historical_bytes(roadmap.MASTER_PATH, old_lpka),
        "lpi_old": lambda: lpi.historical_bytes(roadmap.MASTER_PATH, old_lpi),
        "lkg_old": lambda: lkg.historical_bytes(roadmap.MASTER_PATH, old_lkg),
        "pks_old": lambda: pks.historical_bytes(roadmap.MASTER_PATH, old_pks),
        "rrv_old": lambda: rrv.historical_bytes(roadmap.MASTER_PATH, old_rrv),
        "pod_old": lambda: pod.historical_bytes(roadmap.MASTER_PATH, old_pod),
        "evs_old": lambda: evs.historical_bytes(roadmap.MASTER_PATH, old_evs),
        "e9_old": lambda: e9.historical_bytes(roadmap.MASTER_PATH, old_e9),
        "ccomp_old": lambda: ccomp.historical_bytes(roadmap.MASTER_PATH, old_ccomp),
        "i6v4_old": lambda: i6v4.historical_bytes(roadmap.MASTER_PATH, old_i6v4),
        "dcap_old": lambda: dcap.historical_bytes(roadmap.MASTER_PATH, old_dcap),
        "np5_old": lambda: np5.historical_bytes(roadmap.MASTER_PATH, old_np5),
        "lrp_old": lambda: lrp.historical_bytes(roadmap.MASTER_PATH, old_lrp),
        "wpa3_old": lambda: wpa3.historical_bytes(roadmap.MASTER_PATH, old_wpa3),
        "cfp3_old": lambda: cfp3.historical_bytes(roadmap.MASTER_PATH, old_cfp3),
        "sol_old": lambda: sol.historical_bytes(roadmap.MASTER_PATH, old_sol),
        "mx6_old": lambda: mx6.historical_bytes(roadmap.MASTER_PATH, old_mx6),
        "np4_old": lambda: np4.historical_bytes(roadmap.MASTER_PATH, old_np4),
        "tcv1_old": lambda: tcv1.historical_bytes(roadmap.MASTER_PATH, old_tcv1),
        "wpa2_old": lambda: wpa2.historical_bytes(roadmap.MASTER_PATH, old_wpa2),
        "la2_old": lambda: la2.historical_bytes(roadmap.MASTER_PATH, old_la2),
        "i5v4_old": lambda: i5v4.historical_bytes(roadmap.MASTER_PATH, old_i5v4),
        "cdh_old": lambda: cdh.historical_bytes(roadmap.MASTER_PATH, old_cdh),
        "cfp2_old": lambda: cfp2.historical_bytes(roadmap.MASTER_PATH, old_cfp2),
        "smx_old": lambda: smx.historical_bytes(roadmap.MASTER_PATH, old_smx),
        "phr_old": lambda: phr.historical_bytes(roadmap.MASTER_PATH, old_phr),
        "sv4_old": lambda: sv4.historical_bytes(roadmap.MASTER_PATH, old_sv4),
        "hs43_old": lambda: hs43.historical_bytes(roadmap.MASTER_PATH, old_hs43),
        "rav3_old": lambda: rav3.historical_bytes(roadmap.MASTER_PATH, old_rav3),
        "deadlines_old": lambda: deadlines.historical_bytes(roadmap.MASTER_PATH, old_deadlines),
        "events_old": lambda: events.historical_bytes(roadmap.MASTER_PATH, old_events),
        "filters_old": lambda: filters.historical_bytes(roadmap.MASTER_PATH, old_filters),
        "loop_old": lambda: loop.historical_bytes(roadmap.MASTER_PATH, old_loop),
        "manifest_old": lambda: manifest.historical_bytes(roadmap.MASTER_PATH, old_manifest),
        "ledger_old": lambda: ledger.historical_bytes(roadmap.MASTER_PATH, old_ledger),
        "adoption_old": lambda: adoption.historical_bytes(roadmap.MASTER_PATH, old_adoption),
        "amendment_old": lambda: amendment.historical_bytes(roadmap.MASTER_PATH, old_amendment),
        "bprofile_old": lambda: bprofile.historical_bytes(roadmap.MASTER_PATH, old_bprofile),
        "mprofile_old": lambda: mprofile.historical_bytes(roadmap.MASTER_PATH, old_mprofile),
        "eprofile_old": lambda: eprofile.historical_bytes(roadmap.MASTER_PATH, old_eprofile),
        "lprofile_old": lambda: lprofile.historical_bytes(roadmap.MASTER_PATH, old_lprofile),
        "fprofile_old": lambda: fprofile.historical_bytes(roadmap.MASTER_PATH, old_fprofile),
        "oprofile_old": lambda: oprofile.historical_bytes(roadmap.MASTER_PATH, old_oprofile),
        "uprofile_old": lambda: uprofile.historical_bytes(roadmap.MASTER_PATH, old_uprofile),
        "jprofile_old": lambda: jprofile.historical_bytes(roadmap.MASTER_PATH, old_jprofile),
        "kprofile_old": lambda: kprofile.historical_bytes(roadmap.MASTER_PATH, old_kprofile),
        "tprofile_old": lambda: tprofile.historical_bytes(roadmap.MASTER_PATH, old_tprofile),
        "zprofile_old": lambda: zprofile.historical_bytes(roadmap.MASTER_PATH, old_zprofile),
        "yprofile_old": lambda: yprofile.historical_bytes(roadmap.MASTER_PATH, old_yprofile),
        "xprofile_old": lambda: xprofile.historical_bytes(roadmap.MASTER_PATH, old_xprofile),
        "pprofile_old": lambda: pprofile.historical_bytes(roadmap.MASTER_PATH, old_pprofile),
        "aprofile_old": lambda: aprofile.historical_bytes(roadmap.MASTER_PATH, old_aprofile),
        "vprofile_old": lambda: vprofile.historical_bytes(roadmap.MASTER_PATH, old_vprofile),
        "cprofile_old": lambda: cprofile.historical_bytes(roadmap.MASTER_PATH, old_cprofile),
        "qprofile_old": lambda: qprofile.historical_bytes(roadmap.MASTER_PATH, old_qprofile),
        "hprofile_old": lambda: hprofile.historical_bytes(roadmap.MASTER_PATH, old_hprofile),
        "dprofile_old": lambda: dprofile.historical_bytes(roadmap.MASTER_PATH, old_dprofile),
        "sprofile_old": lambda: sprofile.historical_bytes(roadmap.MASTER_PATH, old_sprofile),
        "wprofile_old": lambda: wprofile.historical_bytes(roadmap.MASTER_PATH, old_wprofile),
        "rprofile_old": lambda: rprofile.historical_bytes(roadmap.MASTER_PATH, old_rprofile),
        "gprofile_old": lambda: gprofile.historical_bytes(roadmap.MASTER_PATH, old_gprofile),
        "iprofile_old": lambda: iprofile.historical_bytes(roadmap.MASTER_PATH, old_iprofile),
        "nprofile_old": lambda: nprofile.historical_bytes(roadmap.MASTER_PATH, old_nprofile),
        "resolution_old": lambda: resolution.historical_bytes(roadmap.MASTER_PATH, old_resolution),
        "account_old": lambda: account.historical_bytes(roadmap.MASTER_PATH, old_account),
        "canary_old": lambda: canary.historical_bytes(roadmap.MASTER_PATH, old_canary),
        "isolated_old": lambda: isolated.historical_bytes(roadmap.MASTER_PATH, old_isolated),
        "portable_old": lambda: portable.historical_bytes(roadmap.MASTER_PATH, old_portable),
        "proof_old": lambda: proof.historical_bytes(roadmap.MASTER_PATH, old_proof),
        "recheck_old": lambda: recheck.historical_bytes(roadmap.MASTER_PATH, old_recheck),
        "verifier_old": lambda: verifier.historical_bytes(roadmap.MASTER_PATH, old_verifier),
        "linux_old": lambda: linux.historical_bytes(roadmap.MASTER_PATH, old_linux),
        "performance_old": lambda: performance.historical_bytes(roadmap.MASTER_PATH, old_performance),
        "runner_old": lambda: runner.historical_bytes(roadmap.MASTER_PATH, old_runner),
        "roadmap_old": lambda: roadmap.historical_bytes(roadmap.MASTER_PATH, old_roadmap),
    }
    calls[route]()
    original = profile.regular_bytes

    def changed_reader(relative):
        value = original(relative)
        return value + b" " if relative == profile.AUTHORITY_PATH else value

    monkeypatch.setattr(profile, "regular_bytes", changed_reader)
    with pytest.raises(ValueError, match="one record history authority digest"):
        calls[route]()


def test_catalog_uses_only_pinned_parsed_data_and_checks_each_input_again(monkeypatch):
    current = layer_packets()
    profile._packet_rules()

    def unexpected_yaml(_raw):
        pytest.fail("catalog projection must not reparse every predecessor YAML")

    monkeypatch.setattr(profile, "safe_load", unexpected_yaml)
    assert profile.validate_packet_payloads(current) is None
    current["MET-001"]["objective"] += " changed after a successful call"
    with pytest.raises(ValueError, match="changed packet payload"):
        profile.validate_packet_payloads(current)


def test_historical_catalog_reuses_frozen_packet_pins_but_rechecks_authority(monkeypatch):
    current = packets()

    def unexpected(*_args, **_kwargs):
        pytest.fail("historical traversal must not reparse authority or packet YAML")

    monkeypatch.setattr(profile, "authority", unexpected)
    monkeypatch.setattr(profile, "safe_load", unexpected)
    assert len(profile.historical_catalog(current)) == 354


def test_historical_catalog_does_not_initialize_predecessor_packet_rules(monkeypatch):
    current = packets()
    profile._packet_rules_for.cache_clear()
    original = profile.regular_bytes
    packet_reads = []

    def counted(path):
        if path.startswith("task-packets/"):
            packet_reads.append(path)
        return original(path)

    monkeypatch.setattr(profile, "regular_bytes", counted)
    assert len(profile.historical_catalog(current)) == 354
    assert packet_reads == ["task-packets/" + profile.NEW_PACKET + ".yaml"]
    assert profile._packet_rules_for.cache_info().currsize == 0


def test_full_packet_expectations_initialize_once_and_remain_immutable(monkeypatch):
    profile._packet_rules_for.cache_clear()
    original = profile.safe_load
    parsed = []

    def counted(raw):
        parsed.append(raw)
        return original(raw)

    monkeypatch.setattr(profile, "safe_load", counted)
    rules = profile._packet_rules()
    assert len(rules) == 355 and len(parsed) == 354
    assert profile._packet_rules() is rules and len(parsed) == 354
    with pytest.raises(TypeError):
        rules["MET-001"] = ("0" * 64, "0" * 64)


def test_first_full_packet_check_refuses_changed_old_yaml(monkeypatch):
    current = layer_packets()
    profile._packet_rules_for.cache_clear()
    original = profile.regular_bytes

    def changed_reader(path):
        raw = original(path)
        return raw + b" " if path == "task-packets/MET-001.yaml" else raw

    monkeypatch.setattr(profile, "regular_bytes", changed_reader)
    with pytest.raises(ValueError, match="packet YAML drift: MET-001"):
        profile.validate_packet_payloads(current)
    assert profile._packet_rules_for.cache_info().currsize == 0


def test_cached_expected_rules_do_not_cache_payload_or_authority_verdict(monkeypatch):
    current = layer_packets()
    profile.validate_packet_payloads(current)
    current["MET-001"]["objective"] += " unreviewed"
    with pytest.raises(ValueError, match="changed packet payload: MET-001"):
        profile.validate_packet_payloads(current)
    original = profile.regular_bytes

    def changed_reader(path):
        raw = original(path)
        return raw + b" " if path == profile.AUTHORITY_PATH else raw

    monkeypatch.setattr(profile, "regular_bytes", changed_reader)
    with pytest.raises(ValueError, match="one record history authority digest"):
        profile.validate_packet_payloads(current)


def test_cached_expected_rules_are_bound_to_source_root(tmp_path, monkeypatch):
    current = layer_packets()
    profile.validate_packet_payloads(current)
    authority_dir = tmp_path / "architecture"
    authority_dir.mkdir()
    (authority_dir / "one-record-authority.json").write_bytes(
        profile.regular_bytes(profile.AUTHORITY_PATH))
    (tmp_path / "task-packets").mkdir()
    monkeypatch.setattr(profile, "ROOT", tmp_path)
    with pytest.raises(FileNotFoundError):
        profile.validate_packet_payloads(current)


@pytest.mark.parametrize("fault", ["opaque", "cycle", "changed"])
def test_historical_traversal_leaves_predecessor_refusal_to_its_owner(fault):
    current = packets()
    if fault == "opaque":
        current["MET-001"] = object()
    elif fault == "cycle":
        cycle = {}
        cycle["self"] = cycle
        current["MET-001"] = cycle
    else:
        current["MET-001"]["objective"] += " changed"
    previous = profile.historical_catalog(current)
    assert previous["MET-001"] is current["MET-001"]
    with pytest.raises(ValueError, match="changed packet payload"):
        profile.validate_packet_payloads(profile.successor.historical_catalog(current))


@pytest.mark.parametrize("fault", ["payload", "yaml"])
def test_historical_traversal_freshly_checks_its_own_packet(monkeypatch, fault):
    current = packets()
    if fault == "payload":
        current[profile.NEW_PACKET]["objective"] += " changed"
    else:
        original = profile.regular_bytes

        def changed_reader(path):
            raw = original(path)
            return raw + b" " if path == "task-packets/" + profile.NEW_PACKET + ".yaml" else raw

        monkeypatch.setattr(profile, "regular_bytes", changed_reader)
    with pytest.raises(ValueError):
        profile.historical_catalog(current)


def test_validator_checks_current_disk_packet_bytes_after_parsing(monkeypatch):
    original = profile.regular_bytes

    def changed_reader(path):
        raw = original(path)
        return raw + b" " if path == "task-packets/MET-001.yaml" else raw

    monkeypatch.setattr(profile, "regular_bytes", changed_reader)
    with pytest.raises(ValueError, match="packet YAML drift"):
        profile.validate()


@pytest.mark.parametrize("mutation", ["append", "duplicate_literal"])
def test_normalized_validator_pin_rejects_source_mutation(monkeypatch, mutation):
    original = profile.regular_bytes

    def changed_reader(path):
        raw = original(path)
        if path == profile.VALIDATOR_PATH:
            raw += (b"\n# unreviewed\n" if mutation == "append" else
                    b'\nAUTHORITY_SHA256 = "' + profile.AUTHORITY_SHA256.encode() + b'"\n')
        return raw

    monkeypatch.setattr(profile, "regular_bytes", changed_reader)
    # The newer MET-PERF-052 layer refuses a mutated validator before this layer.
    with pytest.raises(ValueError, match="unreviewed current source: scripts/validate_met_perf_051.py"):
        profile.validate()


@pytest.mark.parametrize("fault", ["duplicate", "boolean", "negative", "out_of_bounds", "encoding", "empty", "overlap"])
def test_inverse_parser_refuses_ambiguous_or_unbounded_hunks(monkeypatch, fault):
    record = deepcopy(profile.authority())
    path = next(iter(record["changedFiles"]))
    hunks = record["changedFiles"][path]["reverseHunks"]
    if fault == "duplicate":
        hunks.insert(0, deepcopy(hunks[0]))
    elif fault == "boolean":
        hunks[0]["at"] = True
    elif fault == "negative":
        hunks[0]["at"] = -1
    elif fault == "out_of_bounds":
        hunks[0]["at"] = profile.MAX_FILE_BYTES + 1
    elif fault == "encoding":
        hunks[0]["insertBase64"] += "!"
    elif fault == "empty":
        hunks[0]["insertBase64"] = hunks[0]["removeBase64"]
    else:
        hunks[:] = [{"at": 0, "removeBase64": "YWJj", "insertBase64": "eA=="},
                    {"at": 1, "removeBase64": "Yg==", "insertBase64": "eQ=="}]
    monkeypatch.setattr(profile, "authority", lambda: record)
    with pytest.raises(ValueError):
        profile._rules()


def test_inverse_rules_and_packet_expectations_are_immutable():
    path = next(iter(profile._PROJECTION_RULES))
    with pytest.raises(TypeError):
        profile._PROJECTION_RULES[path] = {}
    with pytest.raises(TypeError):
        profile._PROJECTION_RULES[path]["afterSha256"] = "0" * 64
    with pytest.raises(TypeError):
        profile._PACKET_BYTE_RULES["MET-001"] = "0" * 64
    with pytest.raises(TypeError):
        profile._packet_rules()["MET-001"] = ("0" * 64, "0" * 64)
    raw = profile.regular_bytes(path)
    with pytest.raises(ValueError, match="inverse hunk current bytes"):
        profile._inverse(raw, ((0, b"not-current", b"old"),))
    with pytest.raises(ValueError, match="inverse hunk bounds"):
        profile._inverse(raw, ((len(raw) + 1, b"", b"old"),))


def test_ambiguous_test_projections_are_refused(monkeypatch):
    path = changed_test()
    current = profile.regular_bytes(path)
    before = profile.historical_bytes(path, current)
    rules = dict(profile._PROJECTION_RULES)
    rules["tests/ambiguous_unreviewed.py"] = rules[path]
    monkeypatch.setattr(profile, "_PROJECTION_RULES", MappingProxyType(rules))
    with pytest.raises(ValueError, match="ambiguous current test"):
        profile.historical_test_bytes(current)
    with pytest.raises(ValueError, match="ambiguous predecessor test"):
        profile.current_test_bytes(before)


@pytest.mark.parametrize("raw", [b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}'])
def test_authority_parser_rejects_duplicate_and_nonfinite_data(raw):
    with pytest.raises(ValueError):
        profile.parse(raw)


@pytest.mark.parametrize("route", [profile.historical_test_bytes, profile.current_test_bytes])
def test_mutable_test_input_is_refused(route):
    with pytest.raises(ValueError, match="test bytes required"):
        route(bytearray(b"mutable"))


@pytest.mark.parametrize("path", ["/absolute", "../outside", "a/../b", "a//b", "a\\b", "a\nb"])
def test_untrusted_source_paths_are_refused(path):
    with pytest.raises(ValueError, match="relative source path"):
        profile.historical_bytes(path, b"input")


def test_unlinked_bounded_source_reads(tmp_path, monkeypatch):
    monkeypatch.setattr(profile, "ROOT", tmp_path)
    original = tmp_path / "plain"
    original.write_bytes(b"source")
    assert profile.regular_bytes("plain") == b"source"
    (tmp_path / "alias").symlink_to(original)
    with pytest.raises(ValueError, match="bounded regular source file"):
        profile.regular_bytes("alias")
    os.link(original, tmp_path / "hardlink")
    with pytest.raises(ValueError, match="bounded regular source file"):
        profile.regular_bytes("plain")
    (tmp_path / "outside").mkdir()
    (tmp_path / "ancestor").symlink_to(tmp_path / "outside", target_is_directory=True)
    with pytest.raises(ValueError, match="linked source ancestor"):
        profile.regular_bytes("ancestor/file")


def test_source_read_detects_concurrent_change(tmp_path, monkeypatch):
    monkeypatch.setattr(profile, "ROOT", tmp_path)
    target = tmp_path / "plain"
    target.write_bytes(b"source")
    original = Path.read_bytes

    def racing_read(path):
        raw = original(path)
        if path == target:
            target.write_bytes(b"changed and longer")
        return raw

    monkeypatch.setattr(Path, "read_bytes", racing_read)
    with pytest.raises(ValueError, match="source changed during read"):
        profile.regular_bytes("plain")


def test_changed_historical_tests_retain_their_test_identities():
    def identities(raw):
        names = []

        def visit(nodes, prefix=""):
            for node in nodes:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
                    names.append(prefix + node.name)
                elif isinstance(node, ast.ClassDef):
                    visit(node.body, prefix + node.name + ".")

        visit(ast.parse(raw).body)
        assert len(names) == len(set(names))
        return set(names)

    for path in profile._PROJECTION_RULES:
        if path.startswith("tests/") and path.endswith(".py"):
            current = profile.regular_bytes(path)
            before = profile.historical_bytes(path, current)
            gone = sorted(identities(before) - identities(current))
            found = (len(gone), _sha("\n".join(gone).encode("utf-8")))
            assert found == GONE_NAMES.get(path, (0, _sha(b""))), path
    assert set(GONE_NAMES) <= set(profile._PROJECTION_RULES)


def test_new_projection_has_no_predecessor_validator_import():
    tree = ast.parse(profile.regular_bytes(profile.VALIDATOR_PATH))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert "validate_" not in (node.module or "")
        elif isinstance(node, ast.Import):
            # Only the newer successor layer may be imported, never a predecessor.
            assert all("validate_" not in alias.name or alias.name == "validate_met_perf_052"
                       for alias in node.names)


def _count_authority_reads(monkeypatch):
    counts = {}
    for module in (profile.successor, profile, m036, m035, m034, m033, m032, m031, m030, m029, m028, m027, m026, m025, m024, m023, m022, m021, m020, m019, m018, m017, m016, m015, m014, m013, m012, m011, m010, m009, p050, m008, m007, m006, p049, a008, r001, v007, p047, a007, v046, v006, sec5, perf45, sec4, vf5, sec3, cpp, adopt6, ev12, perf43, gov5, adopt5, gov4, ml8, pod2, ml9, lpka, lpi, lkg, pks, rrv, pod, evs, e9, ccomp, i6v4, dcap, np5, lrp, wpa3, cfp3, sol, mx6, np4, tcv1, wpa2, la2, i5v4, cdh, cfp2, smx, phr, sv4, hs43, rav3, deadlines, events, filters, loop, manifest, ledger, adoption, amendment, bprofile, mprofile, eprofile, lprofile, fprofile, oprofile, uprofile, jprofile, kprofile, tprofile, zprofile, yprofile, xprofile, pprofile, aprofile, vprofile, cprofile, qprofile, hprofile, dprofile, sprofile, wprofile, rprofile, gprofile, iprofile, nprofile, resolution, account, canary, isolated, portable, proof, recheck, verifier, linux, performance, runner):
        original = module.regular_bytes

        def counted(relative, _module=module, _original=original):
            if relative == _module.AUTHORITY_PATH:
                counts[_module.__name__] = counts.get(_module.__name__, 0) + 1
            return _original(relative)

        monkeypatch.setattr(module, "regular_bytes", counted)
    return counts


@pytest.mark.parametrize("route", ["changed", "old_bytes", "unchanged", "historical_test", "current_test"])
def test_every_newer_authority_is_read_exactly_once_per_route(monkeypatch, route):
    """Linear rechecks: one fresh complete read of each authority per public call."""
    path = changed_test()
    raw = profile.regular_bytes(path)
    before = runner.historical_bytes(path, raw)
    counts = _count_authority_reads(monkeypatch)
    calls = {
        "changed": lambda: runner.historical_bytes(path, raw),
        "old_bytes": lambda: runner.historical_bytes(path, before),
        "unchanged": lambda: runner.historical_bytes("architecture/repositories.yaml", b"unrelated"),
        "historical_test": lambda: runner.historical_test_bytes(raw),
        "current_test": lambda: runner.current_test_bytes(before),
    }
    calls[route]()
    expected = {module.__name__: 1 for module in (profile.successor, profile, m036, m035, m034, m033, m032, m031, m030, m029, m028, m027, m026, m025, m024, m023, m022, m021, m020, m019, m018, m017, m016, m015, m014, m013, m012, m011, m010, m009, p050, m008, m007, m006, p049, a008, r001, v007, p047, a007, v046, v006, sec5, perf45, sec4, vf5, sec3, cpp, adopt6, ev12, perf43, gov5, adopt5, gov4, ml8, pod2, ml9, lpka, lpi, lkg, pks, rrv, pod, evs, e9, ccomp, i6v4, dcap, np5, lrp, wpa3, cfp3, sol, mx6, np4, tcv1, wpa2, la2, i5v4, cdh, cfp2, smx, phr, sv4, hs43, rav3, deadlines, events, filters, loop, manifest, ledger, adoption, amendment, bprofile, mprofile, eprofile, lprofile, fprofile, oprofile, uprofile, jprofile, kprofile, tprofile, zprofile, yprofile, xprofile, pprofile, aprofile, vprofile, cprofile, qprofile, hprofile, dprofile, sprofile, wprofile, rprofile, gprofile, iprofile, nprofile, resolution, account, canary, isolated, portable, proof, recheck, verifier, linux, performance, runner)}
    if route == "current_test":
        # The forward route reads this layer's newest bytes and then projects them forward once more.
        assert all(counts[name] >= 1 for name in expected) and set(counts) == set(expected)
    else:
        assert counts == expected


# MET-PERF-051 (one record for each passed test, K = 0): this era's check, and a failing case for every check. Every mutant
# below is applied to plain data handed to the layer's pure checks: nothing in the layer or its subject files is patched or
# swapped, but for the cases of authority()'s and validate()'s own refusals, which hand them a changed record in the parser's or
# the authority's place, and for these six: validate()'s cases commands and packet_form (its own packet with one member changed,
# the payloads' check out of the way), its case layer_check (the era's digests emptied), the list of calls and what they are
# handed (recorders in the checks' and the reader's places), the payloads' inventory (a changed record), the reader's digest line
# (the reader's bytes with that line twice) and the frame's own refusals (a changed record or a changed rule). In validate()'s and
# the payloads' cases a loader that parses each text once stands in the loader's place. Every read goes through the head's era
# reader (C18). Some file names of the step are parameters by number, so that no test's name holds one.
import base64 as _b64

VALIDATE = profile.validate_met_perf_051
OWN_PATH = "task-packets/MET-PERF-051.yaml"
V_TESTS = {
    "S": ("test_s_the_commands_are_the_predecessors_as_they_are", "test_s_a_wrong_list_is_refused",
          "test_s_a_value_that_is_no_list_is_refused"),
    "V1": ("test_v1_every_era_file_is_bound_by_its_digest", "test_v1_a_bound_read_needs_its_records_digest",
           "test_v1_the_packet_files_are_exactly_the_seven"),
    "V2": ("test_v2_the_four_changed_files_give_their_older_bytes_back", "test_v2_other_older_bytes_are_refused"),
    "E2": ("test_e2_the_base_files_are_unchanged", "test_e2_each_neighbour_of_the_module_is_held"),
    "E3": ("test_e3_authored_hunks_only_at_the_named_lines", "test_e3_every_named_span_has_its_hunk",
           "test_e3_a_malformed_hunk_is_refused_with_e3s_own_message", "test_e3_each_named_file_has_its_own_refusals",
           "test_e3_an_added_line_is_no_changed_line", "test_e3_a_second_hunk_at_a_named_span_is_refused"),
    "V4": ("test_v4_the_registry_differs_from_the_base_by_the_one_rider",
           "test_v4_the_riders_version_is_an_integer_by_type"),
    "V6": ("test_v6_the_hunk_class_record_rechecks_in_full", "test_v6_both_steps_are_integers_by_type",
           "test_v6_the_readers_digest_line_stands_once"),
}
COMMANDS_MESSAGE = "acceptance commands: the predecessor's 64, as they are"
V1_BOUND = "MET-PERF-051 reviewed bytes are bound: "
V1_DRIFT = "unreviewed MET-PERF-051 source: "
V1_READ = "MET-PERF-051 bound read: "
V1_READ_DRIFT = "MET-PERF-051 bound file drift: "
V1_FILES = "MET-PERF-051 V1 the packet files are exactly the seven"
V1_FILE = "MET-PERF-051 V1 a packet file's bytes equal its pinned digest: "
V2_FILES = "MET-PERF-051 V2 the changed packet files are exactly the four"
V2_FILE = "MET-PERF-051 V2 a changed packet file gives its older bytes back: "
E2_BYTES = "MET-PERF-051 E2 the base files equal their base bytes"
E2_NAMED = "MET-PERF-051 E2 this step changes no base file"
E3_ONLY = "MET-PERF-051 E3 class-other hunks fall only on the named files"
E3_CARRY = "MET-PERF-051 E3 the named file carries its authored hunk: "
E3_SHAPE = "MET-PERF-051 E3 the named file's reverse hunks are well formed: "
E3_LINES = "MET-PERF-051 E3 an authored hunk lies at its named lines: "
E3_SPAN = "MET-PERF-051 E3 every named span has its authored hunk: "
V4_MESSAGE = "the registry differs from the base by exactly the MET-PERF-051 packet rider"
V6_CLOSED = "MET-PERF-051 V6 the hunk-class record is closed and names this layer's authority"
V6_PINNED = "MET-PERF-051 V6 the hunk-class record's vocabulary and rule digest are v2.5's"
V6_CONTEXT = "MET-PERF-051 V6 the hunk-class record's context is this step's names"
V6_COVER = "MET-PERF-051 V6 the hunk-class record lists one class per hunk for exactly the changed files"
V6_RECHECK = "MET-PERF-051 V6 a recorded class re-checks by position: "
READER = "ci/chain_checkpoint.py"
NAMED = "tests/test_ci_performance.py"     # an authored (class-other) hunk, one of the head's ERRATA_LINES keys
STARTER = "scripts/run_validator.py"
COMMANDS = "023acc114d43d3211f11ab42adf17bef58642da22877293d7df6f10c5a158466"     # MET-036's 64, as they are
README, LIMITS = "architecture/diagnostic-one-record/README.md", "architecture/diagnostic-one-record/limits.json"
CHANGED = {     # the packet's changed files: the digest before the step and after it
    "ci/pytest_diagnostics.py":
        ("289591d27e0b0e9d4918dc0c6989147d60b400dfd682d64a228031d278b19576",
         "d7b7c9a4c89a9b7286d96fedb42d6c75fac1aabed63cb2e432191a7340f73cec"),
    "tests/test_diagnostic_repair.py":
        ("a9a8f405fdfc2f6c937b93a4bacdd6edca7e57c5b5125cb00d5ce0ab4f00d93c",
         "81520a2c2dc0529fc7668a0215da509c3c86ba6213d846496df54106b7dae5b8"),
    "tests/test_met_perf_043_oracle.py":
        ("83c6cd5a989c2ccd7fd293b73e75feea37232dfa91565fd2268ead20f25fb90f",
         "9703f10c45485419a6a55c94953995c93bdbcbaeb3cbe9f680e29fd4d1e30b63"),
    "tests/test_pytest_diagnostics.py":
        ("e9fb71a91f3b7ba1a8d8ddd9c311605fe9304f7b3d7b58dccf2ba758a34fddc7",
         "2881b5e7487c88f7ca58da1774dcc6805948348d17c752db76fbdf4c2e7684ac"),
}
ADDED = {     # its new files
    "architecture/diagnostic-one-record/README.md":
        "28be5c9add259c3090b979b779aa8404b41a6860356f40447306382b262adebf",
    "architecture/diagnostic-one-record/limits.json":
        "5880909cba821af22022e353f28ce8627cd9e0155188f8feb746a5324f21d424",
    "tests/test_met_perf_051_one_record_oracle.py":
        "8474074343052b2336198a058781f995b0104b917eef150265dd009af8e28416",
}
GONE_NAMES = {     # a changed test file that does not keep every earlier test name: how many go, and the digest of their sorted list
    "tests/test_met_perf_043_oracle.py":
        (2, "3c42e906b32ba00a7c2bb7dce90c6d8aa27c9471bcbd0a847860bbf6ecfcaa45"),
}
NEIGHBOURS = {     # what the module works with, and the records of its two older packets; none of them changes
    "architecture/diagnostic-caps/README.md":
        "8216ec1b3e12bbce15fead83884517251db77d3034ee63e7a92c24591f4af4bf",
    "architecture/diagnostic-caps/limits.json":
        "5b95b1a42bc15a4de3a8f74e7520ee09da94a15ddd00ef2e8da2c738ca4f0a2c",
    "architecture/diagnostic-end-only/README.md":
        "8cfcf561f55bea00b7ac970ef4baa1e48798dfde731aadc88c39456e49e10965",
    "architecture/diagnostic-end-only/boundaries.json":
        "973dd3b6f843d8a83e2fcc0cc600aa1013a4d23c6363aa5636437594c525b792",
    "ci/chain_checkpoint.py":
        "8c8789073698f4e7441b6fda6e7fae8675ad9e8cdd3b30c1a4471809fdc874a0",
    "ci/parallel_suite.py":
        "3781c13371a31363cecc13dd381c80f8532a78488b2c412ebc4e85c38bf99cd3",
    "conftest.py":
        "ca9230511c1c4c14aed3099fb82733900491893c70538b644a3f4d33aa304fad",
}
STEP_CHANGED = (     # the earlier members' files that this step's counts change; E2 holds the others
    "scripts/validate_linux_readiness.py",
    "tests/test_parallel_suite.py",
)
# every authored hunk's base lines; a hunk that takes nothing from the base, new lines before line n or text put inside
# line n, has the span (n, n - 1)
SPANS = {
    "architecture/oracle-identity-met-perf-043.json": (
        (5, 5), (8, 8), (9, 9), (13, 13), (14, 14), (18, 18),
        (21, 21), (22, 22), (23, 23), (24, 24), (28, 28), (29, 29),
        (32, 36)),
    "ci/pytest_diagnostics.py": (
        (5, 4), (19, 18), (55, 54), (71, 70), (85, 85), (87, 87),
        (89, 89), (94, 93), (97, 96), (106, 105), (113, 112), (123, 123),
        (129, 129), (133, 132), (134, 134), (137, 137), (163, 163), (197, 196),
        (198, 197), (206, 205), (213, 212), (215, 215), (216, 216), (235, 234),
        (236, 237), (241, 241), (242, 242), (266, 265), (267, 267), (271, 270),
        (283, 283), (284, 284), (286, 286), (293, 292), (317, 317), (345, 344),
        (346, 346), (348, 348), (351, 352), (385, 385)),
    "tests/test_ci_performance.py": ((169, 169),),
    "tests/test_credential_lifecycle.py": ((362, 362),),
    "tests/test_diagnostic_repair.py": ((133, 133),),
    "tests/test_met_perf_043_oracle.py": (
        (7, 6), (34, 34), (98, 97), (153, 153), (171, 170), (172, 172),
        (184, 184), (278, 277), (306, 306), (311, 310), (313, 312), (396, 395),
        (399, 398), (431, 430), (460, 459), (530, 531), (536, 536), (549, 549),
        (551, 550), (559, 559), (561, 560), (565, 565), (578, 578), (741, 741),
        (743, 742), (776, 775), (786, 785), (814, 814), (815, 815), (816, 816),
        (826, 826), (837, 837), (838, 838), (847, 846), (880, 879), (1193, 1193),
        (1195, 1194), (1198, 1197), (1615, 1614), (1627, 1627), (1686, 1685), (1689, 1688),
        (1692, 1691), (1697, 1697), (1700, 1699), (1757, 1756)),
    "tests/test_pytest_diagnostics.py": (
        (70, 74), (76, 76), (77, 77), (113, 112), (326, 326), (328, 328),
        (495, 494), (554, 554), (560, 560), (569, 569), (576, 576), (587, 587),
        (592, 591), (613, 613), (615, 615), (642, 642), (737, 737), (747, 748),
        (750, 750), (816, 815)),
}
FILE_NUMBERS = ["file%d" % number for number in range(1, len(SPANS) + 1)]
B1, B2 = "ci/parallel_suite.py", "conftest.py"     # two base files
DEEP = b"[" * 200000 + b"]" * 200000     # a JSON text nested deeper than the reader's recursion limit


def _chain_packets():
    """The current packets (CONTRACT_294 erratum E6's form): names from current_catalog_names(); each file's bytes
    through the head's era reader, parsed by safe_load as validate() parses them."""
    return {name: profile.safe_load(profile.reviewed_bytes("task-packets/" + name + ".yaml"))
            for name in current_catalog_names()}


def _sha(raw):
    import hashlib
    return hashlib.sha256(raw).hexdigest()


def _raises(message, call):
    with pytest.raises(ValueError, match=re.escape(message)):
        call()


def _json(value):
    return (json.dumps(value, indent=1, ensure_ascii=False) + "\n").encode("utf-8")


def _twice(raw, member):
    """raw with the last member of that name written twice, both times with its own value and on one line: the value read
    is the same, so only the rule against a duplicate member can refuse it."""
    at = raw.rindex(b'"' + member + b'":')
    end = raw.index(b"\n", at)
    assert raw[end - 1:end] == b","
    mutant = raw[:end] + b" " + raw[at:end] + raw[end:]
    assert json.loads(mutant) == json.loads(raw)
    return mutant


def test_every_check_has_a_test_that_makes_it_fail():
    names = {name for name, value in globals().items() if name.startswith("test_") and callable(value)}
    assert sorted(V_TESTS) == ["E2", "E3", "S", "V1", "V2", "V4", "V6"]
    assert all(test in names for tests in V_TESTS.values() for test in tests)


def test_the_contract_holds_for_this_era():
    assert VALIDATE(_chain_packets()) is None


def test_the_era_holds_the_packet_files_the_neighbours_and_the_fixed_reads():
    assert not hasattr(profile, "PRODUCT_PACKETS")     # K = 0
    record = profile.authority()
    assert profile.PACKET_FILES == tuple(sorted((*CHANGED, *ADDED))) and len(profile.PACKET_FILES) == 7
    assert set(ADDED) <= set(record["newFiles"]) and set(CHANGED) <= set(record["changedFiles"])
    assert all(record["newFiles"][path] == profile.ERA_SHA256[path] == sha for path, sha in ADDED.items())
    for path, (before, after) in CHANGED.items():
        row = record["changedFiles"][path]
        assert row["beforeSha256"] == before == profile.OLDER_SHA256[path]
        assert row["afterSha256"] == after == profile.ERA_SHA256[path]
    assert set(profile.OLDER_SHA256) == set(CHANGED)
    assert len(GONE_NAMES) == 1 and set(GONE_NAMES) < set(CHANGED)     # every other test file keeps its earlier test names
    prior = set(m036.PACKET_FILES) | set(m035.PACKET_FILES) | set(m034.PACKET_FILES)
    assert set(STEP_CHANGED) <= prior & set(record["changedFiles"]) and not prior & set(profile.PACKET_FILES)
    assert set(profile.BASE_FILES) == prior - set(STEP_CHANGED) | set(NEIGHBOURS)
    assert len(profile.BASE_FILES) == len(set(profile.BASE_FILES)) == 44
    assert {path: profile.BASE_SHA256[path] for path in NEIGHBOURS} == NEIGHBOURS and len(NEIGHBOURS) == 7
    assert not set(NEIGHBOURS) & (set(record["changedFiles"]) | set(record["newFiles"]))
    assert {B1, B2} <= set(NEIGHBOURS)
    fixed = {profile.REGISTRY_PATH, profile.PACKET_BRIEF, READER}
    assert set(profile.ERA_SHA256) == set(profile.PACKET_FILES) | set(profile.BASE_FILES) | fixed
    for path, expected in profile.ERA_SHA256.items():
        assert _sha(profile.reviewed_bytes(path)) == expected
    assert dict(profile.BASE_SHA256) == {path: profile.ERA_SHA256[path] for path in profile.BASE_FILES}
    assert sorted(record) == ["acceptedBase", "authorityPacket", "baselinePackets", "changedFiles", "newFiles",
                              "packetSha256", "schemaVersion", "validatorNormalizedSha256"]
    assert len(record["baselinePackets"]) == 354
    assert profile.HUNK_RECORD_PATH in record["newFiles"] and profile.HUNK_RECORD_PATH not in profile.ERA_SHA256
    assert "tests/test_met_perf_051.py" in record["newFiles"]
    assert {"scripts/validate_met_036.py", "tests/test_met_036.py"} <= set(record["changedFiles"])
    assert profile.VALIDATOR_PATH not in record["newFiles"] and OWN_PATH not in record["newFiles"]
    assert {path: tuple(spans) for path, spans in profile.ERRATA_LINES.items()} == SPANS
    assert set(SPANS) == set(CHANGED) | {NAMED, "tests/test_credential_lifecycle.py",
                                         "architecture/oracle-identity-met-perf-043.json"}


def test_the_records_of_the_slot_say_what_the_step_is():
    """limits.json names this slot, its base and the module's two digests; the packet's paths under ci/ are the module alone."""
    limits, record = json.loads(profile._verified(LIMITS)), profile.authority()
    module = limits["module"]
    assert (limits["packet"], limits["slot"], limits["evidenceClass"]) == ("MET-PERF-051", 319, "SOURCE_DELTA_ONLY")
    assert limits["acceptedBase"] == {"commit": profile.BASE_COMMIT, "packets": len(profile.authority()["baselinePackets"]), "newestPacket": "MET-036"}
    assert (module["beforeSha256"], module["sha256"]) == CHANGED[module["path"]] and module["recordVersion"] == 3
    assert limits["caps"]["changed"] is False
    assert (limits["caps"]["MAX_EVENTS"], limits["caps"]["MAX_PROCESS_BYTES"]) == (140_000, 30 * 1024 * 1024)
    paths = set(record["changedFiles"]) | set(record["newFiles"])
    assert {path for path in paths if path.startswith("ci/")} == {module["path"]}
    assert profile._verified(README).startswith(b"# One pytest diagnostics record for each passed test (MET-PERF-051)\n")


def _packet(name):
    return profile.safe_load(profile.reviewed_bytes("task-packets/" + name + ".yaml"))


def _commands():
    """The predecessor's list and this packet's."""
    return _packet("MET-036")["offlineAcceptanceCommands"], _packet("MET-PERF-051")["offlineAcceptanceCommands"]


def _put(rows, number, argv):
    """rows with the command of that number, counted from 1, replaced."""
    return [*rows[:number - 1], argv, *rows[number:]]


def _started(argv):
    return [*argv[:6], STARTER, *argv[6:]]


WRONG = {     # the ten wrong lists of the starter's contract: what is done to a right one
    "18_without_the_starter": lambda rows: _put(rows, 18, [word for word in rows[17] if word != STARTER]),
    "64_without_the_starter": lambda rows: _put(rows, 64, [word for word in rows[63] if word != STARTER]),
    "the_starter_twice": lambda rows: _put(rows, 18, _started(rows[17])),
    "the_starter_in_1": lambda rows: _put(rows, 1, _started(rows[0])),
    "the_starter_in_2": lambda rows: _put(rows, 2, _started(rows[1])),
    "one_dropped": lambda rows: rows[:-1],
    "one_added": lambda rows: [*rows, rows[-1]],
    "two_in_the_other_order": lambda rows: _put(_put(rows, 18, rows[18]), 19, rows[17]),
    "another_script_as_starter": lambda rows: _put(rows, 18, [
        "scripts/validate_readiness.py" if word == STARTER else word for word in rows[17]]),
    "the_word_of_64_lost": lambda rows: _put(rows, 64, rows[63][:-1]),
}


def test_s_the_commands_are_the_predecessors_as_they_are():
    old, new = _commands()
    assert old == new and len(new) == 64 and sum(argv[6:7] == [STARTER] for argv in new) == 61
    assert _sha(profile.canonical(new)) == COMMANDS == profile.COMMANDS_SHA256 == m036.COMMANDS_SHA256
    assert profile.check_commands(new, old) is None


@pytest.mark.parametrize("change", WRONG)
def test_s_a_wrong_list_is_refused(change):
    """Against the predecessor's list, and also when the predecessor's list has the same fault."""
    old, new = _commands()
    wrong = WRONG[change](new)
    assert wrong != new
    for before in (old, wrong):
        _raises(COMMANDS_MESSAGE, lambda: profile.check_commands(wrong, before))


@pytest.mark.parametrize("value", [None, 64, True, "commands", {}, [64], [None], "a_tuple"])
def test_s_a_value_that_is_no_list_is_refused(value):
    """In either place, and in both at once, with the check's own message and no TypeError."""
    old, new = _commands()
    value = tuple(new) if value == "a_tuple" else value
    for given in ((value, old), (new, value), (value, value)):
        _raises(COMMANDS_MESSAGE, lambda: profile.check_commands(*given))


@pytest.mark.parametrize("change", ["outside_path", "outside_read", "not_a_string", "byte_appended", "crlf", "not_bytes"])
def test_v1_every_era_file_is_bound_by_its_digest(change):
    for path in profile.ERA_SHA256:
        raw = profile._verified(path)
        assert profile._era_bytes(path, raw) is raw
    raw = profile._verified(READER)
    outside = "ci/verify-offline.sh"
    mutants = {
        "outside_path": (lambda: profile._era_bytes(outside, raw), V1_BOUND + outside),
        "outside_read": (lambda: profile._verified(outside), V1_BOUND + outside),
        "not_a_string": (lambda: profile._era_bytes(Path(READER), raw), V1_BOUND),
        "byte_appended": (lambda: profile._era_bytes(READER, raw + b"\n"), V1_DRIFT + READER),
        "crlf": (lambda: profile._era_bytes(READER, raw.replace(b"\n", b"\r\n", 1)), V1_DRIFT + READER),
        "not_bytes": (lambda: profile._era_bytes(READER, raw.decode("utf-8")), V1_DRIFT + READER),
    }
    call, message = mutants[change]
    _raises(message, call)


@pytest.mark.parametrize("change", ["not_a_digest", "wrong_digest"])
def test_v1_a_bound_read_needs_its_records_digest(change):
    """The two refusals of the reader of the hunk-class record and of every changed file."""
    expected = profile.authority()["changedFiles"][NAMED]["afterSha256"]
    assert _sha(profile._bound_read(NAMED, expected)) == expected
    value, message = {"not_a_digest": (expected[:-1], V1_READ), "wrong_digest": ("0" * 64, V1_READ_DRIFT)}[change]
    _raises(message + NAMED, lambda: profile._bound_read(NAMED, value))


@pytest.mark.parametrize("change", ["missing", "extra", "byte"])
def test_v1_the_packet_files_are_exactly_the_seven(change):
    files = {path: profile._verified(path) for path in profile.PACKET_FILES}
    assert profile.check_packet_files(files) is None
    path = profile.PACKET_FILES[0]
    if change == "missing":
        files.pop(path)
        message = V1_FILES
    elif change == "extra":
        files[profile.PACKET_BRIEF] = profile._verified(profile.PACKET_BRIEF)
        message = V1_FILES
    else:
        files[path] = files[path] + b"\n"
        message = V1_FILE + path
    _raises(message, lambda: profile.check_packet_files(files))


# V2, the older bytes of the four changed files ----------------------------------------------------------------------


def _older():
    return {path: profile._undo_this_layer(path, profile._verified(path)) for path in CHANGED}


def test_v2_the_four_changed_files_give_their_older_bytes_back():
    older = _older()
    assert {path: _sha(raw) for path, raw in older.items()} == {path: before for path, (before, _) in CHANGED.items()}
    assert all(older[path] == profile.historical_bytes(path, profile._verified(path)) for path in CHANGED)
    assert profile.check_older_bytes(older) is None and profile.validate_older_bytes() is None


@pytest.mark.parametrize("change", ["missing", "extra", "not_a_dict", "byte", "new_bytes", "text"])
def test_v2_other_older_bytes_are_refused(change):
    """For each of the four in turn: one byte more, the step's own bytes, and a text in the place of the bytes."""
    older = _older()
    if change in ("missing", "extra", "not_a_dict"):
        given = {"missing": dict(list(older.items())[1:]), "extra": dict(older, **{READER: profile._verified(READER)}),
                 "not_a_dict": list(older.items())}[change]
        _raises(V2_FILES, lambda: profile.check_older_bytes(given))
        return
    for path, raw in older.items():
        other = {"byte": raw + b"\n", "new_bytes": profile._verified(path), "text": raw.decode("utf-8")}[change]
        _raises(V2_FILE + path, lambda: profile.check_older_bytes(dict(older, **{path: other})))


def test_canonical_hunks_a_changed_hunk_is_refused():
    """N5 (PACKET_300_r1 section 10; CONTRACT_301 r2 3a): this layer's check_canonical_hunks refuses a rule whose
    reverse hunks are not the canonical byte-minimal ones."""
    assert profile.validate_canonical_hunks() is None
    path, rule = next(iter(profile._PROJECTION_RULES.items()))
    after = profile.reviewed_bytes(path)
    hunks = list(rule["reverseHunks"])
    at, removed, inserted = hunks[0]
    hunks[0] = (at, removed, inserted + b" ")
    _raises("canonical byte-minimal inverse hunks: " + path,
            lambda: profile.check_canonical_hunks(path, dict(rule, reverseHunks=tuple(hunks)), after))


@pytest.mark.parametrize("change", ["base_bytes", "not_bytes"])
def test_canonical_hunks_are_read_from_this_eras_bytes_alone(change):
    """The base's own bytes pass the inverse unchanged, so only the check on the digest refuses them by this message."""
    path, rule = next(iter(profile._PROJECTION_RULES.items()))
    after = profile.reviewed_bytes(path)
    given = profile._undo_this_layer(path, after) if change == "base_bytes" else after.decode("utf-8")
    _raises("unreviewed current source: " + path, lambda: profile.check_canonical_hunks(path, rule, given))


@pytest.mark.parametrize("change", ["byte", "missing", "changed_names_one", "new_names_one", "second_base_byte"])
def test_e2_the_base_files_are_unchanged(change):
    record = profile.authority()
    files = {path: profile._verified(path) for path in profile.BASE_FILES}
    changed, new = dict(record["changedFiles"]), dict(record["newFiles"])
    assert profile.check_base_files(files, changed, new) is None
    message = E2_BYTES
    if change == "byte":
        files[B1] = files[B1] + b"\n"
    elif change == "missing":
        files.pop(B1)
    elif change == "changed_names_one":
        changed[B2], message = {"afterSha256": "0" * 64}, E2_NAMED
    elif change == "new_names_one":
        new[B1], message = "0" * 64, E2_NAMED
    else:
        files[B2] = files[B2].replace(b"\n", b"\n\n", 1)
    _raises(message, lambda: profile.check_base_files(files, changed, new))


@pytest.mark.parametrize("path", NEIGHBOURS)
def test_e2_each_neighbour_of_the_module_is_held(path):
    """Other bytes of it are refused, and so is a step that changes it or calls it new."""
    record = profile.authority()
    files = {name: profile._verified(name) for name in profile.BASE_FILES}
    changed, new = record["changedFiles"], record["newFiles"]
    _raises(E2_BYTES, lambda: profile.check_base_files(dict(files, **{path: files[path] + b"\n"}), changed, new))
    _raises(E2_NAMED, lambda: profile.check_base_files(files, dict(changed, **{path: {"afterSha256": "0" * 64}}), new))
    _raises(E2_NAMED, lambda: profile.check_base_files(files, changed, dict(new, **{path: NEIGHBOURS[path]})))


def _errata_inputs():
    record = profile.authority()
    side = json.loads(profile.reviewed_bytes(profile.HUNK_RECORD_PATH))
    befores = {path: profile._undo_this_layer(path, profile.reviewed_bytes(path)) for path in profile.ERRATA_LINES}
    return side["classes"], record["changedFiles"], befores


def _placed(hunks, position):
    """A hunk's offset in the before bytes (its own plus the shift of the earlier hunks) and its before-text."""
    shift = sum(len(_b64.b64decode(hunk["insertBase64"])) - len(_b64.b64decode(hunk["removeBase64"]))
                for hunk in hunks[:position])
    return hunks[position]["at"] + shift, _b64.b64decode(hunks[position]["insertBase64"])


@pytest.mark.parametrize("change", ["other_elsewhere", "classes_not_dict", "changed_not_dict", "no_authored_hunk",
                                    "file_missing", "before_not_bytes", "before_missing", "moved_lines", "place_only",
                                    "text_only", "end_only", "unknown_class"])
def test_e3_authored_hunks_only_at_the_named_lines(change):
    classes, changed, befores = _errata_inputs()
    assert profile.check_errata(classes, changed, befores) is None
    classes = json.loads(json.dumps(classes))
    position = classes[NAMED].index("other")
    if change == "other_elsewhere":
        path = next(p for p in sorted(classes) if p not in profile.ERRATA_LINES and classes[p])
        classes[path][0] = "other"
        message = E3_ONLY
    elif change == "unknown_class":
        classes[NAMED][position], message = "a class of no vocabulary", E3_ONLY
    elif change == "classes_not_dict":
        classes, message = list(classes.items()), E3_ONLY
    elif change == "changed_not_dict":
        changed, message = list(changed.items()), E3_ONLY
    elif change == "no_authored_hunk":
        classes[NAMED] = ["cascade" if cls == "other" else cls for cls in classes[NAMED]]
        message = E3_CARRY + NAMED
    elif change == "file_missing":
        classes.pop(NAMED)
        message = E3_CARRY + NAMED
    elif change == "before_not_bytes":
        befores = dict(befores, **{NAMED: befores[NAMED].decode("utf-8")})
        message = E3_CARRY + NAMED
    elif change == "before_missing":
        befores = {path: raw for path, raw in befores.items() if path != NAMED}
        message = E3_CARRY + NAMED
    elif change == "moved_lines":     # both halves of the condition at once
        befores = dict(befores, **{NAMED: b"\n" * 10 + befores[NAMED]})
        message = E3_LINES + "%s hunk %d" % (NAMED, position)
    elif change == "end_only":     # the text is at its offset and starts on its named line; it ends one line after it
        before, (at, _) = befores[NAMED], _placed(changed[NAMED]["reverseHunks"], position)
        longer = before[at:before.index(b"\n", before.index(b"\n", at) + 1)]
        start, spans = before[:at].count(b"\n") + 1, profile.ERRATA_LINES[NAMED]
        assert longer.count(b"\n") == 1 and (start, start) in spans
        hunks = [dict(hunk) for hunk in changed[NAMED]["reverseHunks"]]
        hunks[position]["insertBase64"] = _b64.b64encode(longer).decode("ascii")
        changed = dict(changed, **{NAMED: dict(changed[NAMED], reverseHunks=hunks)})
        message = E3_LINES + "%s hunk %d" % (NAMED, position)
    else:     # one half alone (slot 312's head round, F3)
        before, (at, inserted) = befores[NAMED], _placed(changed[NAMED]["reverseHunks"], position)
        assert inserted.strip() and before[at:at + len(inserted)] == inserted and before[:at].count(b"\n") > 1
        if change == "place_only":     # the text is still at its offset; the newlines before it are gone, so it is on line 1
            mutant = before[:at].replace(b"\n", b" ") + before[at:]
            assert mutant[at:at + len(inserted)] == inserted and mutant[:at].count(b"\n") == 0
        else:     # text_only: it is still on its named line; one byte of it, no newline, differs
            first = at + next(place for place, byte in enumerate(inserted) if byte != 10)
            mutant = before[:first] + b"~" + before[first + 1:]
            assert mutant[at:at + len(inserted)] != inserted and mutant.count(b"\n") == before.count(b"\n")
        befores = dict(befores, **{NAMED: mutant})
        message = E3_LINES + "%s hunk %d" % (NAMED, position)
    _raises(message, lambda: profile.check_errata(classes, changed, befores))


@pytest.mark.parametrize("change", ["path_missing", "hunks_missing", "hunks_not_a_list", "member_missing", "hunk_not_a_dict",
                                    "at_not_an_integer", "bad_base64", "no_effect"])
def test_e3_a_malformed_hunk_is_refused_with_e3s_own_message(change):
    """The review's K1-01: a named path without its hunks, or a hunk of another form, leaves with no error but E3's own."""
    classes, changed, befores = _errata_inputs()
    changed = json.loads(json.dumps(changed))
    entry = changed[NAMED]
    hunk = entry["reverseHunks"][0]
    if change == "path_missing":
        changed.pop(NAMED)
    elif change == "hunks_missing":
        entry.pop("reverseHunks")
    elif change == "hunks_not_a_list":
        entry["reverseHunks"] = {str(place): row for place, row in enumerate(entry["reverseHunks"])}
    elif change == "member_missing":
        hunk.pop("insertBase64")
    elif change == "hunk_not_a_dict":
        entry["reverseHunks"][0] = list(hunk.values())
    elif change == "at_not_an_integer":
        hunk["at"] = float(hunk["at"])
    elif change == "bad_base64":
        hunk["removeBase64"] += "!"
    else:
        hunk["removeBase64"] = hunk["insertBase64"]
    _raises(E3_SHAPE + NAMED, lambda: profile.check_errata(classes, changed, befores))


@pytest.mark.parametrize("path", SPANS, ids=FILE_NUMBERS)
@pytest.mark.parametrize("change", ["no_authored_hunk", "moved_lines"])
def test_e3_each_named_file_has_its_own_refusals(path, change):
    """Every named file: its authored hunks gone, and its text on one line, which no named span is."""
    classes, changed, befores = _errata_inputs()
    position = classes[path].index("other")
    assert classes[path].count("other") >= len(SPANS[path])
    if change == "no_authored_hunk":
        classes = dict(classes, **{path: ["cascade" if cls == "other" else cls for cls in classes[path]]})
        message = E3_CARRY + path
    else:
        assert min(first for first, _ in SPANS[path]) > 1
        befores = dict(befores, **{path: befores[path].replace(b"\n", b" ")})
        message = E3_LINES + "%s hunk %d" % (path, position)
    _raises(message, lambda: profile.check_errata(classes, changed, befores))


@pytest.mark.parametrize("path", SPANS, ids=FILE_NUMBERS)
def test_e3_every_named_span_has_its_hunk(path):
    """Each named span has one authored hunk. In a file with more than one, each in turn is called a mechanics form; in a
    file with one, the class list stays whole and the reverse hunks end before it. The span without a hunk is refused."""
    classes, changed, befores = _errata_inputs()
    authored = [position for position, cls in enumerate(classes[path]) if cls == "other"]
    assert len(authored) == len(SPANS[path]) == len(set(SPANS[path]))
    if len(authored) == 1:
        changed = dict(changed, **{path: dict(changed[path], reverseHunks=changed[path]["reverseHunks"][:authored[0]])})
        _raises(E3_SPAN + path, lambda: profile.check_errata(classes, changed, befores))
        return
    for place in authored:
        row = ["cascade" if position == place else cls for position, cls in enumerate(classes[path])]
        _raises(E3_SPAN + path, lambda: profile.check_errata(dict(classes, **{path: row}), changed, befores))


def test_e3_an_added_line_is_no_changed_line():
    """A hunk that changes a named line, with its before-text taken away, takes nothing from the base: its span is
    (n, n - 1), and the file names none like it."""
    classes, changed, befores = _errata_inputs()
    changed = json.loads(json.dumps(changed))
    position = classes[NAMED].index("other")
    assert changed[NAMED]["reverseHunks"][position]["insertBase64"]
    changed[NAMED]["reverseHunks"][position]["insertBase64"] = ""
    _raises(E3_LINES + "%s hunk %d" % (NAMED, position), lambda: profile.check_errata(classes, changed, befores))


def test_e3_a_second_hunk_at_a_named_span_is_refused():
    """The authored hunk written twice, with its class: each of the two lies at the named line with the text that stands
    there, so as a set their spans are the named ones; as a list they are one too many."""
    classes, changed, befores = _errata_inputs()
    position, hunks = classes[NAMED].index("other"), list(changed[NAMED]["reverseHunks"])
    hunk = hunks[position]
    removed, inserted = _b64.b64decode(hunk["removeBase64"]), _b64.b64decode(hunk["insertBase64"])
    hunks.insert(position + 1, dict(hunk, at=hunk["at"] + len(removed) - len(inserted)))
    row = [*classes[NAMED][:position], "other", *classes[NAMED][position:]]
    assert [_placed(hunks, place) for place in (position, position + 1)] == [_placed(hunks, position)] * 2
    changed = dict(changed, **{NAMED: dict(changed[NAMED], reverseHunks=hunks)})
    _raises(E3_SPAN + NAMED, lambda: profile.check_errata(dict(classes, **{NAMED: row}), changed, befores))


@pytest.mark.parametrize("change", ["no_rider", "second_rider", "rider_not_last", "brief_byte", "other_entry", "series",
                                    "kind", "path", "digest", "version", "rider_member_added", "not_bytes", "not_json",
                                    "not_dict", "briefs_not_a_list", "briefs_missing", "brief_not_bytes",
                                    "given_not_a_dict", "member_twice", "deep"])
def test_v4_the_registry_differs_from_the_base_by_the_one_rider(change):
    raw = profile._verified(profile.REGISTRY_PATH)
    briefs = {profile.PACKET_BRIEF: profile._verified(profile.PACKET_BRIEF)}
    assert profile.check_registry(raw, briefs) is None
    registry = json.loads(raw)
    assert _json(registry) == raw
    rider = registry["briefs"][-1]
    if change == "no_rider":
        registry["briefs"] = registry["briefs"][:-1]
    elif change == "second_rider":
        registry["briefs"].append(dict(rider))
    elif change == "rider_not_last":
        registry["briefs"] = [rider] + registry["briefs"][:-1]
    elif change == "brief_byte":
        briefs = {profile.PACKET_BRIEF: briefs[profile.PACKET_BRIEF] + b" "}
    elif change == "other_entry":
        registry["briefs"][0]["version"] = registry["briefs"][0]["version"] + 1
    elif change == "rider_member_added":
        rider["note"] = "x"
    elif change in ("series", "kind", "path", "digest", "version"):
        member, value = {"series": ("series", "MET-PERF-051/contract"), "kind": ("kind", "CONTRACT"),
                         "path": ("path", "architecture/review-briefs/OTHER.md"), "digest": ("sha256", "0" * 64),
                         "version": ("version", 2)}[change]
        assert rider[member] != value
        rider[member] = value
    elif change == "not_dict":
        registry = [registry]
    elif change == "briefs_not_a_list":
        registry["briefs"] = {str(place): row for place, row in enumerate(registry["briefs"])}
    elif change == "briefs_missing":
        registry.pop("briefs")
    elif change == "brief_not_bytes":
        briefs = {profile.PACKET_BRIEF: briefs[profile.PACKET_BRIEF].decode("utf-8")}
    elif change == "given_not_a_dict":
        briefs = list(briefs.items())
    mutant = {"not_bytes": raw.decode("utf-8"), "not_json": raw[:-3], "member_twice": _twice(raw, b"series"),
              "deep": DEEP}.get(change, _json(registry))
    _raises(V4_MESSAGE, lambda: profile.check_registry(mutant, briefs))


@pytest.mark.parametrize("version", ["1", "true", "1.0"])
def test_v4_the_riders_version_is_an_integer_by_type(version):
    """#303: each JSON text equals 1 in Python. The integer, written the same way, is accepted; the other two refuse."""
    registry = json.loads(profile._verified(profile.REGISTRY_PATH))
    briefs = {profile.PACKET_BRIEF: profile._verified(profile.PACKET_BRIEF)}
    value = json.loads(version)
    assert type(registry["briefs"][-1]["version"]) is int and registry["briefs"][-1]["version"] == value
    registry["briefs"][-1]["version"] = value
    written = (json.dumps(registry, indent=1, ensure_ascii=False) + "\n").encode("utf-8")
    if version == "1":
        assert profile.check_registry(written, briefs) is None
    else:
        _raises(V4_MESSAGE, lambda: profile.check_registry(written, briefs))


def _hunk_inputs():
    record = profile.authority()
    raw = profile.reviewed_bytes(profile.HUNK_RECORD_PATH)
    afters = {path: profile.reviewed_bytes(path) for path, entry in record["changedFiles"].items() if "reverseHunks" in entry}
    rule = profile._era_rule(profile.READER_PATH, profile.READER_NAME)
    assert rule.RULE_V25_SHA256 == profile.HUNK_RULE_SHA256 and rule.classify is rule.classify_v25   # [R4-OQ1]
    context = profile._v24_context(record, json.loads(raw)["hunkClassContext"])
    assert context == rule.context_v24(record, json.loads(raw)["hunkClassContext"])
    assert context["products"] == [] and context["steps"] == [1, 1] and context["pairs"] == [[354, 355]]
    return raw, record["changedFiles"], afters, rule.classify, context


def test_v6_the_hunk_class_record_holds_for_this_era():
    raw, changed, afters, classify, context = _hunk_inputs()
    assert _sha(raw) == profile.authority()["newFiles"][profile.HUNK_RECORD_PATH]
    assert profile.check_hunk_record(raw, changed, afters, classify, context, profile.HUNK_RULE_SHA256) is None
    assert "other" in set(json.loads(raw)["classes"][NAMED])


def _changed_context(**members):
    return lambda record: record["hunkClassContext"].update(members)


V6_CHANGES = {     # one change of the record for each clause of the check, with the message that must refuse it
    "member": (V6_CLOSED, lambda record: record.update(extra=1)),
    "member_dropped": (V6_CLOSED, lambda record: record.pop("outcomeStatements")),
    "authority_path": (V6_CLOSED, lambda record: record.update(authorityPath="architecture/other-authority.json")),
    "statement": (V6_CLOSED, lambda record: record.update(
        outcomeStatements=[{"layerSlot": 289, "path": NAMED, "nodeSha256s": ["0" * 64]}])),
    "vocabulary": (V6_PINNED, lambda record: record["hunkClassVocabulary"].pop()),
    "rule_sha": (V6_PINNED, lambda record: record.update(hunkClassRuleSha256="0" * 64)),
    "context_not_a_dict": (V6_CONTEXT, lambda record: record.update(hunkClassContext=[1])),
    "context_member": (V6_CONTEXT, _changed_context(extra=1)),
    "context_packet": (V6_CONTEXT, _changed_context(newPacket="MET-036")),
    "context_validator": (V6_CONTEXT, _changed_context(prevValidator="scripts/validate_met_035.py")),
    "context_test": (V6_CONTEXT, _changed_context(prevTest="tests/test_met_035.py")),
    "count_pairs": (V6_CONTEXT, _changed_context(countPairs=[[313, 315]])),
    "steps": (V6_CONTEXT, _changed_context(steps=[1, 2])),
    "classes_not_a_dict": (V6_COVER, lambda record: record.update(classes=[1])),
    "file_missing": (V6_COVER, lambda record: record["classes"].pop(NAMED)),
    "file_added": (V6_COVER, lambda record: record["classes"].update({"tests/other.py": []})),
    "class_row_not_a_list": (V6_COVER, lambda record: record["classes"].update({NAMED: "other"})),
    "class_not_a_string": (V6_COVER, lambda record: record["classes"].update({NAMED: [1] * len(record["classes"][NAMED])})),
    "count_short": (V6_COVER, lambda record: record["classes"][NAMED].pop()),
}


@pytest.mark.parametrize("change", [*V6_CHANGES, "reader_rule", "relabelled", "unknown_class", "not_bytes", "not_json",
                                    "member_twice", "deep"])
def test_v6_the_hunk_class_record_rechecks_in_full(change):
    raw, changed, afters, classify, context = _hunk_inputs()
    record, rule_sha, message = json.loads(raw), profile.HUNK_RULE_SHA256, V6_CLOSED
    assert _json(record) == raw
    position = record["classes"][NAMED].index("other")
    if change in V6_CHANGES:
        message, alter = V6_CHANGES[change]
        alter(record)
        assert _json(record) != raw
    elif change == "reader_rule":
        rule_sha, message = None, V6_PINNED
    elif change in ("relabelled", "unknown_class"):
        record["classes"][NAMED][position] = "cascade" if change == "relabelled" else "a class of no vocabulary"
        message = V6_RECHECK + "%s hunk %d" % (NAMED, position)
    mutant = {"not_bytes": raw.decode("utf-8"), "not_json": raw[:-3], "deep": DEEP,
              "member_twice": _twice(raw, b"authorityPath")}.get(change, _json(record))
    _raises(message, lambda: profile.check_hunk_record(mutant, changed, afters, classify, context, rule_sha))


@pytest.mark.parametrize("steps", ["[1, 1]", "[true, 1]", "[1, true]", "[1.0, 1]", "[1, 1.0]"])
def test_v6_both_steps_are_integers_by_type(steps):
    """#303: every one equals [1, 1] in Python. Written the same way, the integers pass."""
    raw, changed, afters, classify, context = _hunk_inputs()
    record, value = json.loads(raw), json.loads(steps)
    assert record["hunkClassContext"]["steps"] == value
    record["hunkClassContext"]["steps"] = value
    written = (json.dumps(record, indent=1, ensure_ascii=False) + "\n").encode("utf-8")
    check = lambda: profile.check_hunk_record(written, changed, afters, classify, context, profile.HUNK_RULE_SHA256)
    if steps == "[1, 1]":
        assert check() is None
    else:
        _raises(V6_CONTEXT, check)


def test_v6_the_readers_digest_line_stands_once(monkeypatch):
    """The reader's own digest line written twice: its rule answers as before, and only the count of that line refuses."""
    assert profile.validate_hunk_record() is None
    verified, line = profile._verified, b'\nRULE_V25_SHA256 = "' + profile.HUNK_RULE_SHA256.encode("ascii") + b'"\n'
    assert verified(READER).count(line.strip()) == 1
    monkeypatch.setattr(profile, "_verified", lambda path: verified(path) + (line if path == READER else b""))
    _raises(V6_PINNED, profile.validate_hunk_record)


# the refusals of authority() and validate() themselves, each with its message --------------------------------------


def _changed_member(name, **members):
    return lambda record: record[name].update(members)


ACCEPTED_BASE = "accepted 354-packet base"
AUTHORITY_CHANGES = {
    "member": ("closed one record history authority", lambda record: record.update(extra=1)),
    "schema": (ACCEPTED_BASE, lambda record: record.update(schemaVersion="x")),
    "packet": (ACCEPTED_BASE, lambda record: record.update(authorityPacket="MET-036")),
    "base": (ACCEPTED_BASE, lambda record: record.update(acceptedBase="0" * 40)),
    "baseline_short": (ACCEPTED_BASE, lambda record: record["baselinePackets"].pop("MET-001")),
    "own_packet_in_the_baseline": (ACCEPTED_BASE, lambda record: record["baselinePackets"].update(
        {"MET-PERF-051": record["baselinePackets"].pop("MET-001")})),
    "packet_digest": (ACCEPTED_BASE, lambda record: record.update(packetSha256="0" * 63)),
    "baseline_name": ("predecessor packet identity", lambda record: record["baselinePackets"].update(
        {"met-001": record["baselinePackets"].pop("MET-001")})),
    "new_digest": ("new source digest", _changed_member("newFiles", **{README: "0" * 63})),
    "new_path": ("relative source path", _changed_member("newFiles", **{"../x": "0" * 64})),
    "changed_path": ("relative source path", _changed_member("changedFiles", **{"/x": {}})),
    "new_and_changed": ("disjoint source routes", _changed_member("newFiles", **{NAMED: "0" * 64})),
    "own_validator": ("disjoint source routes", _changed_member("newFiles", **{profile.VALIDATOR_PATH: "0" * 64})),
    "a_packet_yaml": ("disjoint source routes", _changed_member("changedFiles", **{"task-packets/MET-001.yaml": {}})),
}


@pytest.mark.parametrize("change", AUTHORITY_CHANGES)
def test_authority_refuses_a_changed_record_with_its_message(monkeypatch, change):
    message, alter = AUTHORITY_CHANGES[change]
    record = json.loads(profile._checked_authority_raw())
    monkeypatch.setattr(profile, "parse", lambda raw: record)
    assert profile.authority() is record
    alter(record)
    _raises(message, profile.authority)


LOAD, LOADED = profile.safe_load, {}


def _load_once(raw):
    """The head's YAML reader, each text parsed once in this file; a caller does not change what it gets."""
    if raw not in LOADED:
        LOADED[raw] = LOAD(raw)
    return LOADED[raw]


@pytest.mark.parametrize("change", ["catalog", "packet_form", "commands", "path_omitted", "path_unreviewed", "changed_file",
                                    "new_file", "layer_check"])
def test_validate_refuses_each_of_its_own_points_with_its_message(monkeypatch, change):
    """validate() is handed a changed record in the authority's place, or, for its packet's form and its commands, its own
    packet with one member changed and the check of the payloads out of the way; the last case shows that it calls the
    layer's check: the era's digests are taken away, which only that check reads."""
    record = deepcopy(profile.authority())
    monkeypatch.setattr(profile, "safe_load", _load_once)
    monkeypatch.setattr(profile, "authority", lambda: record)
    if change == "catalog":
        record["baselinePackets"].pop("MET-001")
        message = "closed 383-packet catalog retaining the 355-packet checkpoint"
    elif change in ("packet_form", "commands"):
        own_raw = profile.reviewed_bytes(OWN_PATH)
        own = _load_once(own_raw)
        given = (dict(own, warmSourceAccess="ALLOWED") if change == "packet_form"
                 else dict(own, offlineAcceptanceCommands=own["offlineAcceptanceCommands"][:-1]))
        monkeypatch.setattr(profile, "safe_load", lambda raw: given if raw == own_raw else _load_once(raw))
        monkeypatch.setattr(profile, "validate_packet_payloads", lambda packets: None)
        message = "closed source-only one-record packet" if change == "packet_form" else COMMANDS_MESSAGE
    elif change == "path_omitted":
        record["newFiles"]["tests/other.py"] = "0" * 64
        message = "unreviewed or omitted one-record packet path"
    elif change == "path_unreviewed":
        record["newFiles"].pop(README)
        message = "unreviewed or omitted one-record packet path"
    elif change == "changed_file":
        record["changedFiles"][NAMED]["afterSha256"] = "0" * 64
        message = "unreviewed current source: " + NAMED
    elif change == "layer_check":
        monkeypatch.setattr(profile, "ERA_SHA256", {})
        message = V1_BOUND
    else:
        record["newFiles"][LIMITS] = "0" * 64
        message = "new source drift: " + LIMITS
    _raises(message, profile.validate)


# the calls, and the refusals of the inherited part that no case above reaches ----------------------------------------

# in the layer's order; after them the canonical hunks of each changed file
CALLED = ("check_packet_files", "check_older_bytes", "check_base_files", "check_errata", "check_registry",
          "check_hunk_record")


def _recorded(monkeypatch):
    """The layer's check run over the live packets with a recorder in every check's place: (each call with what it was
    handed, each file read through the era reader, the checks' names)."""
    seen, read, verified = [], [], profile._verified
    names = [name for name in vars(profile) if name.startswith("check_")]
    for name in names:
        monkeypatch.setattr(profile, name, lambda *given, name=name: seen.append((name, given)))
    monkeypatch.setattr(profile, "_verified", lambda path: read.append(path) or verified(path))
    assert VALIDATE(_chain_packets()) is None
    return seen, read, names


def test_the_layers_check_calls_every_check_in_its_order(monkeypatch):
    """Each check is a recorder here, so a call that is taken out of validate_met_perf_051, or out of a part that it calls, is
    a gap in the list; so is an era file that is not read first. validate() calls the one of the commands."""
    seen, read, names = _recorded(monkeypatch)
    assert tuple(name for name, _given in seen) == CALLED + ("check_canonical_hunks",) * len(profile._PROJECTION_RULES)
    assert read[:len(profile.ERA_SHA256)] == list(profile.ERA_SHA256)
    assert set(names) == {name for name, _given in seen} | {"check_commands"}


def test_the_layers_checks_are_handed_what_was_read(monkeypatch):
    """A check that is called with an empty value, or with another file's bytes, would refuse nothing: each one is handed
    the live bytes of exactly its own subject."""
    live, record = profile.reviewed_bytes, profile.authority()
    seen, _read, _names = _recorded(monkeypatch)
    given = {}
    for name, values in seen:
        given.setdefault(name, []).append(values)
    files = lambda paths: {path: live(path) for path in paths}
    expected = {
        "check_packet_files": [(files(profile.PACKET_FILES),)], "check_older_bytes": [(_older(),)],
        "check_registry": [(live(profile.REGISTRY_PATH), files((profile.PACKET_BRIEF,)))],
        "check_base_files": [(files(profile.BASE_FILES), record["changedFiles"], record["newFiles"])],
    }
    assert {name: given[name] for name in expected} == expected
    side = json.loads(live(profile.HUNK_RECORD_PATH))
    (classes, changed, befores), = given["check_errata"]
    assert classes == side["classes"] and changed == record["changedFiles"] and set(befores) == set(SPANS)
    assert all(_sha(befores[path]) == record["changedFiles"][path]["beforeSha256"] for path in SPANS)
    (raw, changed, afters, _classify, _context, rule_sha), = given["check_hunk_record"]
    assert json.loads(raw) == side and changed == record["changedFiles"] and rule_sha == profile.HUNK_RULE_SHA256
    assert afters == files(path for path, entry in record["changedFiles"].items() if "reverseHunks" in entry)
    assert set(given) == set(expected) | {"check_errata", "check_hunk_record", "check_canonical_hunks"}


@pytest.mark.parametrize("change", ["other_root", "other_authority", "baseline_digest", "own_digest"])
def test_the_expected_payloads_are_this_catalogs(monkeypatch, change):
    """The expected payloads are frozen for this root and this authority alone, and their digests are the record's."""
    monkeypatch.setattr(profile, "safe_load", _load_once)
    packets = profile.successor.historical_catalog(_chain_packets())
    assert profile.validate_packet_payloads(packets) is None
    if change in ("other_root", "other_authority"):
        given = {"other_root": (profile.ROOT / "tests", profile.AUTHORITY_SHA256),
                 "other_authority": (profile.ROOT, "0" * 64)}[change]
        _raises("packet source identity changed", lambda: profile._packet_rules_for(*given))
        return
    record = deepcopy(profile.authority())
    if change == "baseline_digest":
        record["baselinePackets"]["MET-001"] = "0" * 64
    else:
        record["packetSha256"] = "0" * 64
    monkeypatch.setattr(profile, "authority", lambda: record)
    _raises("pinned packet data inventory", lambda: profile.validate_packet_payloads(packets))


@pytest.mark.parametrize("value, message", [("QR==", "noncanonical inverse hunk"), ("QQ=", "inverse hunk encoding"),
                                            (b"QQ==", "inverse hunk encoding")])
def test_an_inverse_hunk_has_one_encoding(value, message):
    """QQ== and QR== decode to the same byte; only the first is what the encoder writes."""
    assert profile._base64("QQ==") == b"A"
    _raises(message, lambda: profile._base64(value))


def _hunk(at, removed, inserted):
    return {"at": at, "removeBase64": _b64.b64encode(removed).decode("ascii"),
            "insertBase64": _b64.b64encode(inserted).decode("ascii")}


ROUTE_CHANGES = {     # an inverse route that _rules refuses: what is done to the route, and the message
    "a_member_more": ("closed inverse route", lambda route: route.update(note="x")),
    "hunks_overlap": ("ordered inverse hunk", lambda route: route.update(reverseHunks=[_hunk(0, b"abc", b"x"),
                                                                                       _hunk(1, b"b", b"y")])),
    "no_effect": ("effective inverse hunk", lambda route: route.update(reverseHunks=[_hunk(0, b"abc", b"abc")])),
    "past_the_bound": ("bounded inverse payload", lambda route: route.update(
        reverseHunks=[_hunk(profile.MAX_FILE_BYTES, b"a", b"b")])),
}


@pytest.mark.parametrize("change", ROUTE_CHANGES)
def test_the_frame_refuses_a_changed_inverse_route_with_its_message(monkeypatch, change):
    """The chain's common frame: the four refusals of _rules that no case above names."""
    record, (message, alter) = deepcopy(profile.authority()), ROUTE_CHANGES[change]
    monkeypatch.setattr(profile, "authority", lambda: record)
    assert set(profile._rules()) == set(record["changedFiles"])
    alter(record["changedFiles"][NAMED])
    _raises(message, profile._rules)


@pytest.mark.parametrize("change", ["predecessor_too_long", "source_no_bytes", "predecessor_bytes", "current_test",
                                    "packets_no_mapping", "packets_lost"])
def test_the_frame_refuses_changed_bytes_and_packets_with_its_message(monkeypatch, change):
    """The chain's common frame: the six other refusals that no case above names, the last two in both places."""
    current, rule = profile.reviewed_bytes(NAMED), profile._PROJECTION_RULES[NAMED]
    before = profile._undo_this_layer(NAMED, current)
    if change == "predecessor_too_long":
        long = b"x" * (profile.MAX_FILE_BYTES + 1)
        assert profile._inverse(b"", ((0, b"", long[:-1]),)) == long[:-1]
        _raises("bounded predecessor bytes", lambda: profile._inverse(b"", ((0, b"", long),)))
    elif change == "source_no_bytes":
        _raises("bounded source bytes required", lambda: profile.historical_bytes(NAMED, before.decode("utf-8")))
    elif change == "predecessor_bytes":     # the rule names another predecessor than its hunks give
        rules = dict(profile._PROJECTION_RULES, **{NAMED: dict(rule, beforeSha256="0" * 64)})
        monkeypatch.setattr(profile, "_PROJECTION_RULES", rules)
        _raises("predecessor bytes: " + NAMED, lambda: profile._undo_this_layer(NAMED, current))
    elif change == "current_test":     # the rule names another current test than the one in the tree
        rules = dict(profile._PROJECTION_RULES, **{NAMED: dict(rule, afterSha256="0" * 64)})
        monkeypatch.setattr(profile, "_PROJECTION_RULES", rules)
        _raises("current test drift", lambda: profile.current_test_bytes(before))
    else:
        given, message = {"packets_no_mapping": ([], "packet mapping"),
                          "packets_lost": ({}, "unexpected packet addition or loss")}[change]
        for call in (profile.historical_catalog, profile.validate_packet_payloads):
            _raises(message, lambda: call(given))
