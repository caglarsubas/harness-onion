"""Exact source lineage for MET-PERF-055; a K = 3 step: the ledger's reader is off, class rule v2.6, and the publishing of KN-TRANSPORT-001A, CTRL-SQL-FIX-001 and TRUST-SQL-FIX-001; the head keeps the full fan-in (8 own and 134 predecessor routes, every catalog walk and round trip, the full payload loop), reads the current catalog through the head's era reader (C18 amended 2), and the semantic check (the commands, V1, V2, P1 to P9, E2, E3, V6) has a failing case for every refusal, each on plain data."""
import ast
import json
from copy import deepcopy
import os
import re
from pathlib import Path
from types import MappingProxyType

import pytest

from scripts import validate_met_perf_055 as profile
from scripts import validate_met_perf_054 as p054
from scripts import validate_met_perf_053 as p053
from scripts import validate_met_perf_052 as p052
from scripts import validate_met_perf_051 as p051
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
    # The newer MET-039 layer is projected away before this layer's payload checks.
    return profile.successor.historical_catalog(packets())


def changed_test():
    return next(path for path in profile._PROJECTION_RULES if path.startswith("tests/"))


def test_exact_current_source_and_complete_history_chain():
    assert profile.validate() is None
    current = packets()
    accepted = profile.historical_catalog(current)
    assert len(current) == 383 and len(accepted) == 367
    assert set(accepted) == set(current) - {profile.NEW_PACKET, *profile.PRODUCT_PACKETS, profile.successor.NEW_PACKET, *profile.successor.PRODUCT_PACKETS,
                                            profile.successor.successor.NEW_PACKET,
                                            *profile.successor.successor.PRODUCT_PACKETS}
    assert len(p054.historical_catalog(current)) == 363
    assert len(p053.historical_catalog(current)) == 358
    assert len(p052.historical_catalog(current)) == 355
    assert len(p051.historical_catalog(current)) == 354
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
    p054_before = p054.historical_bytes(path, current)
    assert p054.current_test_bytes(p054_before) == current
    p053_before = p053.historical_bytes(path, current)
    assert p053.current_test_bytes(p053_before) == current
    p052_before = p052.historical_bytes(path, current)
    assert p052.current_test_bytes(p052_before) == current
    p051_before = p051.historical_bytes(path, current)
    assert p051.current_test_bytes(p051_before) == current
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


@pytest.mark.parametrize("route", ["authority", "changed", "old_bytes", "unchanged", "historical_test", "current_test", "catalog", "payloads", "p054_old", "p053_old", "p052_old", "p051_old", "m036_old", "m035_old", "m034_old", "m033_old", "m032_old", "m031_old", "m030_old", "m029_old", "m028_old", "m027_old", "m026_old", "m025_old", "m024_old", "m023_old", "m022_old", "m021_old", "m020_old", "m019_old", "m018_old", "m017_old", "m016_old", "m015_old", "m014_old", "m013_old", "m012_old", "m011_old", "m010_old", "m009_old", "p050_old", "m008_old", "m007_old", "m006_old", "p049_old", "a008_old", "r001_old", "v007_old", "p047_old", "a007_old", "v046_old", "v006_old", "sec5_old", "perf45_old", "sec4_old", "vf5_old", "sec3_old", "cpp_old", "adopt6_old", "ev12_old", "perf43_old", "gov5_old", "adopt5_old", "gov4_old", "ml8_old", "pod2_old", "ml9_old", "lpka_old", "lpi_old", "lkg_old", "pks_old", "rrv_old", "pod_old", "evs_old", "e9_old", "ccomp_old", "i6v4_old", "dcap_old", "np5_old", "lrp_old", "wpa3_old", "cfp3_old", "sol_old", "mx6_old", "np4_old", "tcv1_old", "wpa2_old", "la2_old", "i5v4_old", "cdh_old", "cfp2_old", "smx_old", "phr_old", "sv4_old", "hs43_old", "rav3_old", "deadlines_old", "events_old", "filters_old", "loop_old", "manifest_old", "ledger_old", "adoption_old", "amendment_old", "bprofile_old", "mprofile_old", "eprofile_old", "lprofile_old", "fprofile_old", "oprofile_old", "uprofile_old", "jprofile_old", "kprofile_old", "tprofile_old", "zprofile_old", "yprofile_old", "xprofile_old", "pprofile_old", "aprofile_old", "vprofile_old", "cprofile_old", "qprofile_old", "hprofile_old", "dprofile_old", "sprofile_old", "wprofile_old", "rprofile_old", "gprofile_old", "iprofile_old", "nprofile_old", "resolution_old", "account_old", "canary_old", "isolated_old", "portable_old", "proof_old", "recheck_old", "verifier_old", "linux_old", "performance_old", "runner_old", "roadmap_old"])
def test_newest_authority_is_freshly_checked_on_every_route(monkeypatch, route):
    path = changed_test()
    raw = profile.regular_bytes(path)
    before = profile.historical_bytes(path, raw) if route in ("current_test", "old_bytes") else None
    current_packets = packets() if route == "catalog" else None
    layer = layer_packets() if route == "payloads" else None
    master_raw = roadmap.regular_bytes(roadmap.MASTER_PATH)
    old_p054 = p054.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "p054_old" else None
    old_p053 = p053.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "p053_old" else None
    old_p052 = p052.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "p052_old" else None
    old_p051 = p051.historical_bytes(roadmap.MASTER_PATH, master_raw) if route == "p051_old" else None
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
        "p054_old": lambda: p054.historical_bytes(roadmap.MASTER_PATH, old_p054),
        "p053_old": lambda: p053.historical_bytes(roadmap.MASTER_PATH, old_p053),
        "p052_old": lambda: p052.historical_bytes(roadmap.MASTER_PATH, old_p052),
        "p051_old": lambda: p051.historical_bytes(roadmap.MASTER_PATH, old_p051),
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
    with pytest.raises(ValueError, match="checkpoint off history authority digest"):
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
    assert len(profile.historical_catalog(current)) == 367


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
    assert len(profile.historical_catalog(current)) == 367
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
    assert len(rules) == 371 and len(parsed) == 370
    assert profile._packet_rules() is rules and len(parsed) == 370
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
    with pytest.raises(ValueError, match="checkpoint off history authority digest"):
        profile.validate_packet_payloads(current)


def test_cached_expected_rules_are_bound_to_source_root(tmp_path, monkeypatch):
    current = layer_packets()
    profile.validate_packet_payloads(current)
    authority_dir = tmp_path / "architecture"
    authority_dir.mkdir()
    (authority_dir / "checkpoint-off-authority.json").write_bytes(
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
    # The newer MET-039 layer refuses a mutated validator before this layer.
    with pytest.raises(ValueError, match="unreviewed current source: scripts/validate_met_perf_055.py"):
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
            assert identities(before) <= identities(current), path


def test_new_projection_has_no_predecessor_validator_import():
    tree = ast.parse(profile.regular_bytes(profile.VALIDATOR_PATH))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert "validate_" not in (node.module or "")
        elif isinstance(node, ast.Import):
            # Only the newer successor layer may be imported, never a predecessor.
            assert all("validate_" not in alias.name or alias.name == "validate_met_039"
                       for alias in node.names)


def _count_authority_reads(monkeypatch):
    counts = {}
    for module in (profile.successor, profile, p054, p053, p052, p051, m036, m035, m034, m033, m032, m031, m030, m029, m028, m027, m026, m025, m024, m023, m022, m021, m020, m019, m018, m017, m016, m015, m014, m013, m012, m011, m010, m009, p050, m008, m007, m006, p049, a008, r001, v007, p047, a007, v046, v006, sec5, perf45, sec4, vf5, sec3, cpp, adopt6, ev12, perf43, gov5, adopt5, gov4, ml8, pod2, ml9, lpka, lpi, lkg, pks, rrv, pod, evs, e9, ccomp, i6v4, dcap, np5, lrp, wpa3, cfp3, sol, mx6, np4, tcv1, wpa2, la2, i5v4, cdh, cfp2, smx, phr, sv4, hs43, rav3, deadlines, events, filters, loop, manifest, ledger, adoption, amendment, bprofile, mprofile, eprofile, lprofile, fprofile, oprofile, uprofile, jprofile, kprofile, tprofile, zprofile, yprofile, xprofile, pprofile, aprofile, vprofile, cprofile, qprofile, hprofile, dprofile, sprofile, wprofile, rprofile, gprofile, iprofile, nprofile, resolution, account, canary, isolated, portable, proof, recheck, verifier, linux, performance, runner):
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
    expected = {module.__name__: 1 for module in (profile.successor, profile, p054, p053, p052, p051, m036, m035, m034, m033, m032, m031, m030, m029, m028, m027, m026, m025, m024, m023, m022, m021, m020, m019, m018, m017, m016, m015, m014, m013, m012, m011, m010, m009, p050, m008, m007, m006, p049, a008, r001, v007, p047, a007, v046, v006, sec5, perf45, sec4, vf5, sec3, cpp, adopt6, ev12, perf43, gov5, adopt5, gov4, ml8, pod2, ml9, lpka, lpi, lkg, pks, rrv, pod, evs, e9, ccomp, i6v4, dcap, np5, lrp, wpa3, cfp3, sol, mx6, np4, tcv1, wpa2, la2, i5v4, cdh, cfp2, smx, phr, sv4, hs43, rav3, deadlines, events, filters, loop, manifest, ledger, adoption, amendment, bprofile, mprofile, eprofile, lprofile, fprofile, oprofile, uprofile, jprofile, kprofile, tprofile, zprofile, yprofile, xprofile, pprofile, aprofile, vprofile, cprofile, qprofile, hprofile, dprofile, sprofile, wprofile, rprofile, gprofile, iprofile, nprofile, resolution, account, canary, isolated, portable, proof, recheck, verifier, linux, performance, runner)}
    if route == "current_test":
        # The forward route reads this layer's newest bytes and then projects them forward once more.
        assert all(counts[name] >= 1 for name in expected) and set(counts) == set(expected)
    else:
        assert counts == expected


# MET-PERF-055 (checkpoint off, K = 3): this era's check, and a failing case for every check. Every mutant below is applied to
# plain data handed to the layer's pure checks: nothing in the layer or its subject files is patched or swapped, but for the
# cases of authority()'s and validate()'s own refusals, which hand them a changed record in the parser's or the authority's
# place, and for these: validate()'s cases commands and form_* (its own packet with one member changed, the payloads' check
# out of the way), V3's two cases on the rule (the page's digest made to fit), the closer's cases on changed bytes (the reader),
# its case layer_check (the era's digests emptied), the list of calls and what they are handed (recorders in
# the checks' and the reader's places), the payloads' inventory (a changed record), the reader's digest line (the reader's
# bytes with that line twice) and the frame's own refusals (a changed record or a changed rule). In validate()'s and the
# payloads' cases a loader that parses each text once stands in the loader's place. Every read goes through the head's era
# reader (C18). What the changed programs do is the subject of the packet's outside test file, of
# tests/test_class_rule_and_summary.py and of the runner's own test;
# here are two small cases of the runner and two of the shared folders' fixture, each on a copy of the reviewed bytes.
# The head may not import scripts/validate_packet_ownership.py or the dispatch chain; this test loads them (a test may) and
# feeds their live results to the layer's pure checks.
import importlib.util
import signal
import sys
import types
import base64 as _b64

VALIDATE = profile.validate_met_perf_055
OWN_PATH = "task-packets/MET-PERF-055.yaml"
V_TESTS = {
    "S": ("test_s_the_commands_are_the_predecessors_as_they_are", "test_s_a_wrong_list_is_refused",
          "test_s_a_value_that_is_no_list_is_refused"),
    "V1": ("test_v1_every_era_file_is_bound_by_its_digest", "test_v1_a_bound_read_needs_its_records_digest",
           "test_v1_the_packet_files_are_exactly_these", "test_v1_the_packet_files_are_an_object_by_type",
           "test_v1_each_file_is_bytes_by_type"),
    "V2": ("test_v2_the_changed_files_give_their_older_bytes_back", "test_v2_other_older_bytes_are_refused"),
    "V3": ("test_v3_the_release_condition_has_its_bytes_and_its_rule_once", "test_v3_the_older_page_keeps_its_bytes"),
    "P1": ("test_p1_a_products_bytes_equal_the_pinned_digest", "test_p1_a_products_facts_are_the_frozen_ones"),
    "P2": ("test_p2_a_product_keeps_its_predecessors_key_order", "test_p2_both_packets_are_objects_by_type"),
    "P3": ("test_p3_the_meta_packets_allowed_paths_name_every_product", "test_p3_a_plan_is_the_base_plus_its_one_item",
           "test_p3_this_repositorys_plan_holds_the_meta_item_once", "test_p3_the_allowed_paths_are_a_list_by_type",
           "test_p3_a_plan_that_is_no_bytes_is_refused", "test_p3_issue_317s_paragraph_stands_behind_the_item"),
    "P4": ("test_p4_the_registry_differs_from_the_base_by_the_one_rider",
           "test_p4_the_riders_version_is_an_integer_by_type"),
    "P5": ("test_p5_the_products_add_exactly_the_three_listed_diagnostics", "test_p5_the_dispatch_chain_closes_everything",
           "test_p5_the_closed_list_keys_three_exact_messages", "test_p5_the_closer_is_the_outermost_call_of_the_dispatch_chain",
           "test_p5_the_closer_refuses_and_keeps_every_error", "test_p5_a_finding_outside_the_list_stays",
           "test_p5_the_closer_hands_no_error_on"),
    "P6": ("test_p6_one_added_yaml_per_repository", "test_p6_one_yaml_carries_each_products_branch"),
    "P7": ("test_p7_product_comparators_pin_the_comparators", "test_p7_a_product_keeps_its_comparators_commands",
           "test_p7_the_comparator_is_the_last_predecessor", "test_p7_a_pin_is_an_object_by_type",
           "test_p7_a_comparator_without_commands_is_refused"),
    "P8": ("test_p8_r6_and_the_chain_inheritance_records_stay", "test_p8_a_malformed_rule_file_is_refused",
           "test_p8_the_refusals_are_a_list_by_type"),
    "P9": ("test_p9_the_named_exception_stands_in_the_contracts_once",),
    "E2": ("test_e2_the_base_files_are_unchanged", "test_e2_the_held_files_are_held",
           "test_e2_the_three_inputs_are_objects_by_type"),
    "E3": ("test_e3_authored_hunks_only_at_the_named_lines", "test_e3_every_named_span_has_its_hunk",
           "test_e3_a_malformed_hunk_is_refused_with_e3s_own_message", "test_e3_each_named_file_has_its_own_refusals",
           "test_e3_an_added_line_is_no_changed_line", "test_e3_a_second_hunk_at_a_named_span_is_refused",
           "test_e3_a_place_outside_the_file_is_refused_by_the_route"),
    "V6": ("test_v6_the_hunk_class_record_rechecks_in_full", "test_v6_both_steps_are_integers_by_type",
           "test_v6_the_readers_digest_line_stands_once", "test_e3_a_hunk_without_a_class_is_refused_by_v6"),
}
COMMANDS_MESSAGE = "acceptance commands: the predecessor's 64, as they are"
V1_BOUND = "MET-PERF-055 reviewed bytes are bound: "
V1_DRIFT = "unreviewed MET-PERF-055 source: "
V1_READ = "MET-PERF-055 bound read: "
V1_READ_DRIFT = "MET-PERF-055 bound file drift: "
V1_FILES = "MET-PERF-055 V1 the packet files are exactly these"
V1_FILE = "MET-PERF-055 V1 a packet file's bytes equal its pinned digest: "
V2_FILES = "MET-PERF-055 V2 the changed files of the step are exactly these"
V2_FILE = "MET-PERF-055 V2 a changed file of the step gives its older bytes back: "
E2_BYTES = "MET-PERF-055 E2 the base files equal their base bytes"
E2_NAMED = "MET-PERF-055 E2 this step changes no base file"
E3_ONLY = "MET-PERF-055 E3 class-other hunks fall only on the named files"
E3_CARRY = "MET-PERF-055 E3 the named file carries its authored hunk: "
E3_SHAPE = "MET-PERF-055 E3 the named file's reverse hunks are well formed: "
E3_LINES = "MET-PERF-055 E3 an authored hunk lies at its named lines: "
E3_SPAN = "MET-PERF-055 E3 every named span has its authored hunk: "
P4_MESSAGE = "the registry differs from the base by exactly the MET-PERF-055 packet rider"
V6_CLOSED = "MET-PERF-055 V6 the hunk-class record is closed and names this layer's authority"
V6_PINNED = "MET-PERF-055 V6 the hunk-class record's vocabulary and rule digest are v2.6's"
V6_CONTEXT = "MET-PERF-055 V6 the hunk-class record's context is this step's names"
V6_COVER = "MET-PERF-055 V6 the hunk-class record lists one class per hunk for exactly the changed files"
V6_RECHECK = "MET-PERF-055 V6 a recorded class re-checks by position: "
READER = "ci/chain_checkpoint.py"
NAMED = "tests/test_ci_performance.py"     # an authored (class-other) hunk, one of the head's ERRATA_LINES keys
OWN_TEST = "tests/test_met_perf_055.py"
RUNNER, RUNNER_PAGE, RUNNER_TEST, SUMMARY = "ci/run_packet_argv.py", "docs/TRUSTED_RUNNER_CONTRACT.md", "ci/test_offline_runner.py", "ci/pytest_diagnostics.py"
SHARED_FOLDERS = "tests/conftest.py"
STARTER, ORDER = "scripts/run_validator.py", "scripts/chain_order.py"
COMMANDS = "023acc114d43d3211f11ab42adf17bef58642da22877293d7df6f10c5a158466"     # the predecessor's 64, as they are
CHANGED = {     # the changed files of the step: the digest before it and after it
    "architecture/chain-checkpoint/README.md":
        ("0586f41c2721244f41032ebe1ef3ae9bae1277ba529909160b8eec0981a50214",
         "e129c45efd9238690e6f3941a2855d994766dd6f308a6a8d8aabfc3370cd17c7"),
    "architecture/oracle-identity-met-perf-043.json":
        ("7427f67fd3f9e70259e7b4d0b7d625196ffb3c0eae3b1478d94c6bbb27f7f69d",
         "f58315e41f515a75daf97bc29d935fc068763d1924fee4882806bce9fb51af66"),
    "architecture/oracle-identity-met-perf-051-one-record.json":
        ("2d7502254c5e46d91d8e8232e49fca7933bcd642fb75ac4be6972753cce68cc1",
         "5d6f9fa892107ce06a43bd38daa94ef2b3de2a416c82e2b5ba2bdff081848c96"),
    "ci/chain_checkpoint.py":
        ("8c8789073698f4e7441b6fda6e7fae8675ad9e8cdd3b30c1a4471809fdc874a0",
         "7f74ed4457821a096ac0b7dfe43f8560ef3d676b4f377a27f43e371d85ec8678"),
    "ci/pytest_diagnostics.py":
        ("d7b7c9a4c89a9b7286d96fedb42d6c75fac1aabed63cb2e432191a7340f73cec",
         "17504629753c1c96c77da17af21426569c2a8a61395af918241a112c0a800846"),
    "ci/run_packet_argv.py":
        ("685670563ab682825c8eaaa0781dd476b395be10788187614ce6d91c57d1bab3",
         "f58baf6dd2b6f89bd82aea3891c8789c5a0eeb7586d82b042a33ecf1add0c0f8"),
    "conftest.py":
        ("ca9230511c1c4c14aed3099fb82733900491893c70538b644a3f4d33aa304fad",
         "3b83866e00afbaca22030623d1d9e6a37e02fc5ff7518ddfb39d562cbd3fb3a6"),
    "docs/TRUSTED_RUNNER_CONTRACT.md":
        ("ae8aeb93320b60cb0e7a8930d35bce9f6d26535b4cad39f936a113372a99f7e6",
         "b2ff09e0ea36d038e8eb3938a696982e61af05a2b780b667ca739339931c6132"),
    "tests/test_chain_checkpoint.py":
        ("e180305507635edae4adbf691238e6117d976775984c777e31ca392b4263de14",
         "ef21caa8e7255b572fb650782dba34b2aca2d27098c9270f82412c11120c9af8"),
    "tests/test_diagnostic_repair.py":
        ("81520a2c2dc0529fc7668a0215da509c3c86ba6213d846496df54106b7dae5b8",
         "63f7bc25fdc7b27d6348c26a9f16f581a0a59cf48346e196a63dabf84a3560f1"),
    "tests/test_met_perf_043_oracle.py":
        ("9703f10c45485419a6a55c94953995c93bdbcbaeb3cbe9f680e29fd4d1e30b63",
         "263711fb58ceb610431e44d9c30b216dbd5531e59da89530166af230193306c5"),
    "tests/test_met_perf_051_one_record_oracle.py":
        ("8474074343052b2336198a058781f995b0104b917eef150265dd009af8e28416",
         "8063f7d408bb86bb8a72410d7676755f083e8b9968dffa787ca7a8170996951e"),
    "tests/test_pytest_diagnostics.py":
        ("2881b5e7487c88f7ca58da1774dcc6805948348d17c752db76fbdf4c2e7684ac",
         "3cc0a6e331a77cdc3fbf74f4d4d612f3114f799d633418351cbfb1007bafd679"),
    "tests/test_run_validator.py":
        ("3abbbc227b0e6e8cb88fcfbc6c08d175c0dfd6b555552f3e79b6212e1b4c7f8f",
         "1c78bd42da7df00e2246eccf9d258ea511eb91c2c3685d6cf9a74e6bf27b17f5"),
}
ADDED = {     # the packet's own new files: the outside author's file, the closed list, the page on the Linux release condition and the class rule's test
    "architecture/checkpoint-off-guest-pairs.json":
        "943be46ece7ea5ccb4b426f1884c6f105cad0c8e01bd10e66038e3e70eb512f7",
    "docs/alpha-2/LINUX_RELEASE_CONDITION.md":
        "aabd72064cc508dfe00d5eb867c69d1da9339f2af234a52ab93deeadd15a2be1",
    "tests/test_class_rule_and_summary.py":
        "ce30f0a43196a59409e4cd456b39defe73d4de2d58d15e514843dd818a2651e1",
    "tests/test_met_perf_055_checkpoint_off_oracle.py":
        "661656bbfb56df271d99a5d2d16fb54643eb8a08b1aa0ce18738bc73ae2ffa87",
}
PRODUCTS = ("KN-TRANSPORT-001A", "CTRL-SQL-FIX-001", "TRUST-SQL-FIX-001")     # CONTRACT_323 O3's order
FIRST, LAST = PRODUCTS[0], PRODUCTS[-1]
PREDECESSORS = {     # E9: exactly these, in this order; the last one is the comparator
    "KN-TRANSPORT-001A": ["KN-TRANSPORT-001"],
    "CTRL-SQL-FIX-001": ["CTRL-TRANSPORT-002A", "CTRL-CLOSURE-001", "CTRL-CONSOLE-HONEST-001", "CTRL-SETUP-LATER-001", "CTRL-STATUS-HONEST-001",
        "CTRL-EXIT-001"],
    "TRUST-SQL-FIX-001": ["TRUST-OBS-001", "TRUST-SAFE-OPA-001"],
}
COMPARATOR = {name: names[-1] for name, names in PREDECESSORS.items()}
PLAN00 = "docs/repositories/00-harness-engineering.md"
PLAN04 = "docs/repositories/04-mas-harness-control-plane.md"
PLAN = {
    "KN-TRANSPORT-001A": "docs/repositories/07-mas-harness-knowledge-plane.md",
    "CTRL-SQL-FIX-001": "docs/repositories/04-mas-harness-control-plane.md",
    "TRUST-SQL-FIX-001": "docs/repositories/09-mas-harness-trust-plane.md",
}
PLACE = {     # the new item's line in its plan
    "KN-TRANSPORT-001A": 426,
    "CTRL-SQL-FIX-001": 209,
    "TRUST-SQL-FIX-001": 178,
}
ITEM = {
    "KN-TRANSPORT-001A": b"9. `KN-TRANSPORT-001A-offline-transport`: ",
    "CTRL-SQL-FIX-001": b"21. `CTRL-SQL-FIX-001-migrations-that-run`: ",
    "TRUST-SQL-FIX-001": b"12. `TRUST-SQL-FIX-001-migrations`: ",
}
CLASS = "oracle"     # the word in the name of an outside test file that gives it its class and its gate
OUTSIDE = "tests/test_met_perf_055_checkpoint_off_" + CLASS + ".py"
HELD = (RUNNER_TEST, "docs/alpha-2/LINUX_READINESS.md")     # held beside the earlier members' files
RECORDS = tuple(path for path in profile.BASE_FILES if path.startswith("architecture/" + CLASS + "-identity-"))     # of the earlier outside files
BASE_TIE = "architecture/chain-inheritance/base-tie.json"
CHAIN_RECORD = "architecture/chain-inheritance/decisions.md"
CHAIN_RULE = "architecture/chain-inheritance/rule.json"
STEP_CHANGED = (     # the earlier members' files that this step changes, less this packet's own; E2 holds the others
    "tests/test_parallel_suite.py",
)
SPANS = {     # every authored hunk's base lines; (n, n - 1) is a hunk that only adds lines before line n
    "architecture/chain-checkpoint/README.md": ((282, 281),),
    "architecture/oracle-identity-met-perf-043.json": (
        (5, 5), (8, 8), (13, 13), (18, 18), (19, 19), (22, 22),
        (23, 23), (24, 24), (25, 25), (29, 29), (30, 30), (33, 35)),
    "architecture/oracle-identity-met-perf-051-one-record.json": (
        (5, 5), (8, 8), (13, 13), (18, 18), (19, 19), (22, 22),
        (23, 23), (24, 24), (25, 25), (29, 29), (30, 30), (33, 33),
        (34, 34), (35, 35), (37, 38)),
    "ci/chain_checkpoint.py": (
        (82, 81), (111, 111), (563, 562), (565, 566), (681, 681), (683, 684),
        (774, 774), (786, 786), (891, 891), (892, 892)),
    "ci/pytest_diagnostics.py": ((368, 367), (401, 400), (438, 437)),
    "ci/run_packet_argv.py": ((92, 91), (105, 105), (237, 237), (238, 237)),
    "conftest.py": ((5, 4), (59, 59)),
    "docs/TRUSTED_RUNNER_CONTRACT.md": ((109, 109),),
    "docs/repositories/04-mas-harness-control-plane.md": ((209, 208),),
    "docs/repositories/07-mas-harness-knowledge-plane.md": ((426, 425),),
    "docs/repositories/09-mas-harness-trust-plane.md": ((178, 177),),
    "scripts/validate_conformance_reference_measurement.py": ((622, 621), (649, 649)),
    "task-packets/README.md": ((2048, 2047),),
    "tests/test_chain_checkpoint.py": ((674, 674), (679, 678)),
    "tests/test_ci_performance.py": ((169, 169),),
    "tests/test_conformance_consumer_closure.py": ((132, 132), (133, 132), (158, 157)),
    "tests/test_conformance_performance_followup.py": ((123, 123), (124, 123), (149, 148)),
    "tests/test_conformance_reference_measurement.py": ((203, 203), (224, 223)),
    "tests/test_conformance_successor_checkpoint.py": ((188, 188), (190, 190)),
    "tests/test_credential_lifecycle.py": ((362, 362),),
    "tests/test_diagnostic_repair.py": ((133, 133), (134, 134)),
    "tests/test_met_perf_043_oracle.py": (
        (109, 108), (927, 927), (928, 928), (1921, 1920), (1952, 1952), (1964, 1963),
        (2073, 2072), (2074, 2074), (2075, 2075)),
    "tests/test_met_perf_051_one_record_oracle.py": ((163, 162), (164, 163), (175, 175), (269, 269)),
    "tests/test_pytest_diagnostics.py": ((945, 945), (1231, 1230)),
    "tests/test_run_validator.py": ((247, 246),),
}
FILE_NUMBERS = ["file%d" % number for number in range(1, len(SPANS) + 1)]
B1, B2 = "tests/conftest.py", "scripts/chain_order.py"     # two base files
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


def _record_of(path):
    """The identity record of an outside test file, by its name."""
    return "architecture/%s-identity-%s.json" % (CLASS, path.split("/")[-1][len("test_"):-len("_" + CLASS + ".py")].replace("_", "-"))


def test_every_check_has_a_test_that_makes_it_fail():
    names = {name for name, value in globals().items() if name.startswith("test_") and callable(value)}
    assert sorted(V_TESTS) == ["E2", "E3", "P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9", "S", "V1", "V2", "V3", "V6"]
    assert all(test in names for tests in V_TESTS.values() for test in tests)


def test_the_contract_holds_for_this_era():
    assert VALIDATE(_chain_packets()) is None


def test_the_era_holds_the_packet_files_the_base_files_and_the_fixed_reads():
    record = profile.authority()
    assert len(CHANGED) == 14 and len(ADDED) == 4
    assert profile.PRODUCT_PACKETS == PRODUCTS == tuple(profile.PRODUCT_FACTS)
    products = {"task-packets/" + name + ".yaml" for name in PRODUCTS}
    assert profile.PACKET_FILES == tuple(sorted({*CHANGED, *ADDED, *products, *PLAN.values()}))
    assert len(profile.PACKET_FILES) == len(CHANGED) + len(ADDED) + 2 * len(PRODUCTS) and set(PLAN.values()) <= set(record["changedFiles"])
    assert all(record["changedFiles"][path]["afterSha256"] == profile.ERA_SHA256[path] for path in (*PLAN.values(), PLAN00))
    assert not products & (set(record["changedFiles"]) | set(record["newFiles"]))
    assert set(ADDED) <= set(record["newFiles"]) and set(CHANGED) <= set(record["changedFiles"])
    assert all(record["newFiles"][path] == profile.ERA_SHA256[path] == sha for path, sha in ADDED.items())
    for path, (before, after) in CHANGED.items():
        row = record["changedFiles"][path]
        assert row["beforeSha256"] == before == profile.OLDER_SHA256[path]
        assert row["afterSha256"] == after == profile.ERA_SHA256[path]
    assert set(profile.OLDER_SHA256) == set(CHANGED) >= {READER, SUMMARY, RUNNER, RUNNER_PAGE}
    assert {profile.PAIRS_PATH, profile.CONDITION_PATH} < set(ADDED) and profile.PAIRS_SHA256 == ADDED[profile.PAIRS_PATH]
    prior = set(p054.PACKET_FILES) | set(p053.PACKET_FILES) | set(p052.PACKET_FILES)
    own = set(profile.PACKET_FILES)
    assert set(STEP_CHANGED) <= (prior & set(record["changedFiles"])) - own
    outside = [path for path in prior if path.startswith("tests/") and path.endswith("_" + CLASS + ".py")]
    assert set(RECORDS) == {_record_of(path) for path in outside} and len(RECORDS) == len(outside) == 3
    assert [path for path in ADDED if path.endswith("_" + CLASS + ".py")] == [OUTSIDE] and _record_of(OUTSIDE) not in profile.ERA_SHA256
    renewed = {_record_of(path) for path in CHANGED if path.endswith("_" + CLASS + ".py")}     # a changed outside file has its record replaced in the same step
    assert len(renewed) == 2 and renewed == {path for path in CHANGED if path.startswith("architecture/" + CLASS + "-identity-")} and not renewed & set(RECORDS)
    assert set(profile.BASE_FILES) == prior - set(STEP_CHANGED) - own | {*HELD, *RECORDS}
    assert len(profile.BASE_FILES) == len(set(profile.BASE_FILES)) == 29 and not {*HELD, *RECORDS} & prior
    assert not set(profile.BASE_FILES) & (set(record["changedFiles"]) | set(record["newFiles"]))
    assert {B1, B2} <= set(profile.BASE_FILES)
    fixed = {profile.REGISTRY_PATH, profile.PACKET_BRIEF, READER, PLAN00, profile.V2_RULE_PATH, *profile.V3_RECORDS}
    fixed |= {"task-packets/" + name + ".yaml" for name in (*COMPARATOR.values(), profile.PAIR_PARTNER)} | {profile.CHAIN_PATH}
    assert set(profile.ERA_SHA256) == set(profile.PACKET_FILES) | set(profile.BASE_FILES) | fixed
    for path, expected in profile.ERA_SHA256.items():
        assert _sha(profile.reviewed_bytes(path)) == expected
    assert dict(profile.BASE_SHA256) == {path: profile.ERA_SHA256[path] for path in profile.BASE_FILES}
    assert sorted(record) == ["acceptedBase", "authorityPacket", "baselinePackets", "changedFiles", "newFiles",
                              "packetSha256", "productComparators", "productPackets", "schemaVersion",
                              "validatorNormalizedSha256"]
    assert not set(PRODUCTS) & set(record["baselinePackets"])
    assert list(record["productPackets"]) == list(record["productComparators"]) == list(PRODUCTS)
    assert dict(record["productPackets"]) == {name: profile.ERA_SHA256["task-packets/" + name + ".yaml"]
                                              for name in PRODUCTS}
    assert [record["productPackets"][name][:8] for name in PRODUCTS] == ["01dec534", "9c84c46e", "3c282cfc"]
    assert record["productComparators"] == {name: dict(pin) for name, pin in profile.COMPARATORS.items()}
    assert {name: pin["packet"] for name, pin in record["productComparators"].items()} == COMPARATOR
    assert all(pin["sha256"] == record["baselinePackets"][pin["packet"]] == profile.ERA_SHA256[
        "task-packets/" + pin["packet"] + ".yaml"] for pin in record["productComparators"].values())
    assert len(record["baselinePackets"]) == 367
    assert profile.HUNK_RECORD_PATH in record["newFiles"] and profile.HUNK_RECORD_PATH not in profile.ERA_SHA256
    assert OWN_TEST in record["newFiles"]
    assert {"scripts/validate_met_perf_054.py", "tests/test_met_perf_054.py"} <= set(record["changedFiles"])
    assert profile.VALIDATOR_PATH not in record["newFiles"] and OWN_PATH not in record["newFiles"]
    assert {path: tuple(spans) for path, spans in profile.ERRATA_LINES.items()} == SPANS
    assert set(CHANGED) <= set(SPANS) <= set(record["changedFiles"])


def test_the_changed_programs_are_the_contracts_and_no_other_file_of_ci_changes():
    """CONTRACT_323, section 4a. Under ci/ and .github/ the packet changes three files; the runner's published test, the starter, the
    order, the ownership validator, the Makefile and the tests' own conftest keep their bytes, and so do the ledger's records."""
    record = profile.authority()
    assert {path: (before[:8], after[:8]) for path, (before, after) in CHANGED.items()} == {
        "architecture/chain-checkpoint/README.md": ("0586f41c", "e129c45e"),
        "architecture/oracle-identity-met-perf-043.json": ("7427f67f", "f58315e4"),
        "architecture/oracle-identity-met-perf-051-one-record.json": ("2d750225", "5d6f9fa8"),
        "ci/chain_checkpoint.py": ("8c878907", "7f74ed44"),
        "ci/pytest_diagnostics.py": ("d7b7c9a4", "17504629"),
        "ci/run_packet_argv.py": ("68567056", "f58baf6d"),
        "conftest.py": ("ca923051", "3b83866e"),
        "docs/TRUSTED_RUNNER_CONTRACT.md": ("ae8aeb93", "b2ff09e0"),
        "tests/test_chain_checkpoint.py": ("e1803055", "ef21caa8"),
        "tests/test_diagnostic_repair.py": ("81520a2c", "63f7bc25"),
        "tests/test_met_perf_043_oracle.py": ("9703f10c", "263711fb"),
        "tests/test_met_perf_051_one_record_oracle.py": ("84740743", "8063f7d4"),
        "tests/test_pytest_diagnostics.py": ("2881b5e7", "3cc0a6e3"),
        "tests/test_run_validator.py": ("3abbbc22", "1c78bd42"),
    }
    paths = set(record["changedFiles"]) | set(record["newFiles"])
    assert {path for path in paths if path.startswith(("ci/", ".github/"))} == {READER, SUMMARY, RUNNER}
    ledger = "architecture/chain-checkpoint/"
    assert {path for path in paths if path.startswith(ledger)} == {ledger + "README.md", profile.HUNK_RECORD_PATH}
    assert {RUNNER_TEST, SHARED_FOLDERS} <= set(profile.BASE_FILES) and not {
        RUNNER_TEST, STARTER, ORDER, "Makefile", "tests/test_release_lock_registration.py", "scripts/validate_packet_ownership.py", SHARED_FOLDERS} & paths


def _module(tmp_path, path):
    """The program of this era, run from a copy of its reviewed bytes."""
    copy = tmp_path / ("era_" + path.split("/")[-1])
    copy.write_bytes(profile._verified(path))
    spec = importlib.util.spec_from_file_location(copy.stem, copy)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# the runner, and the fixture for the shared folders ------------------------------------------------------------------


def test_the_runner_refuses_a_named_pipe_without_a_writer_at_once(tmp_path):
    runner, pipe = _module(tmp_path, RUNNER), tmp_path / "packet.yaml"
    os.mkfifo(pipe)

    def late(*_):
        raise TimeoutError("the runner waited in opening the pipe")

    before = signal.signal(signal.SIGALRM, late)
    signal.alarm(5)
    try:
        with pytest.raises(runner.PacketTransportError, match="regular file"):
            runner.read_packet_bytes(pipe)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, before)


def test_a_close_that_fails_keeps_the_runners_own_lines(tmp_path, monkeypatch, capfd):
    """The packet's digest is asked again after the first command; there the close fails."""
    runner, packet, true = _module(tmp_path, RUNNER), tmp_path / "packet.yaml", os.close
    packet.write_bytes(b"id: X\n")
    real = runner.verify_packet_digest

    def close(descriptor):
        true(descriptor)
        raise OSError("made up")

    def asked(path, wanted):
        with monkeypatch.context() as patch:
            patch.setattr(runner.os, "close", close)
            return real(path, wanted)

    monkeypatch.setattr(runner, "verify_packet_digest", asked)
    commands = [[sys.executable, "-I", "-B", "-c", "print(%r)" % word] for word in ("one", "two")]
    with pytest.raises(runner.PacketTransportError, match="packet cannot be closed"):
        runner.run_commands(commands, environment={"PATH": os.environ["PATH"]}, packet_path=packet, packet_digest=_sha(b"id: X\n"), phase="t")
    out = capfd.readouterr().out
    assert "t refused: 1 PacketChanged" in out and "t stopped: PacketTransportError; not run: 2 to 2" in out
    assert "two" not in out.replace("print('two')", "")


@pytest.mark.parametrize("change", ["st_uid", "st_ino"])
def test_another_owner_or_another_folder_above_a_tree_is_refused(tmp_path, change):
    """Slot 322's content review, C14-N1: of a shared folder the links, the size and the times may change, its owner and its identity
    not. The nine fields are the Linux runner's own; tests/test_runner_shared_folder.py holds them."""
    names = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    fields = lambda look: tuple(getattr(look, name) for name in names)
    runner, look = types.SimpleNamespace(identity=fields), tmp_path.lstat()
    changed = lambda **members: types.SimpleNamespace(**{**{name: getattr(look, name) for name in names}, **members})
    with _module(tmp_path, SHARED_FOLDERS)._shared_folders_may_change([runner], [tmp_path]):
        assert runner.identity(look) == runner.identity(changed(st_nlink=0, st_size=1, st_mtime_ns=2, st_ctime_ns=3)) == fields(look)[:5]
        assert runner.identity(changed(**{change: getattr(look, change) + 1})) != runner.identity(look)
    assert runner.identity is fields


def _packet(name):
    return profile.safe_load(profile.reviewed_bytes("task-packets/" + name + ".yaml"))


def _commands():
    """The predecessor's list and this packet's."""
    return _packet("MET-PERF-054")["offlineAcceptanceCommands"], _packet("MET-PERF-055")["offlineAcceptanceCommands"]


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
    assert _sha(profile.canonical(new)) == COMMANDS == profile.COMMANDS_SHA256 == p054.COMMANDS_SHA256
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
def test_v1_the_packet_files_are_exactly_these(change):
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


@pytest.mark.parametrize("change", ["none", "rows", "names", "another_mapping"])
def test_v1_the_packet_files_are_an_object_by_type(change):
    files = {path: profile._verified(path) for path in profile.PACKET_FILES}
    value = {"none": None, "rows": list(files.items()), "names": list(files), "another_mapping": MappingProxyType(files)}[change]
    _raises(V1_FILES, lambda: profile.check_packet_files(value))


def test_v1_each_file_is_bytes_by_type():
    """The same bytes in another type have the same digest."""
    files = {path: profile._verified(path) for path in profile.PACKET_FILES}
    for path, raw in files.items():
        _raises(V1_FILE + path, lambda: profile.check_packet_files(dict(files, **{path: bytearray(raw)})))


# V2, the older bytes of the changed files of the step -------------------------------------------------------------


def _older():
    return {path: profile._undo_this_layer(path, profile._verified(path)) for path in CHANGED}


def test_v2_the_changed_files_give_their_older_bytes_back():
    older = _older()
    assert {path: _sha(raw) for path, raw in older.items()} == {path: before for path, (before, _) in CHANGED.items()}
    assert all(older[path] == profile.historical_bytes(path, profile._verified(path)) for path in CHANGED)
    assert profile.check_older_bytes(older) is None and profile.validate_older_bytes() is None


@pytest.mark.parametrize("change", ["missing", "extra", "not_a_dict", "byte", "new_bytes", "text"])
def test_v2_other_older_bytes_are_refused(change):
    """For each of them in turn: one byte more, the step's own bytes, and a text in the place of the bytes."""
    older = _older()
    if change in ("missing", "extra", "not_a_dict"):
        given = {"missing": dict(list(older.items())[1:]), "extra": dict(older, **{profile.PACKET_BRIEF: profile._verified(profile.PACKET_BRIEF)}),
                 "not_a_dict": list(older.items())}[change]
        _raises(V2_FILES, lambda: profile.check_older_bytes(given))
        return
    for path, raw in older.items():
        other = {"byte": raw + b"\n", "new_bytes": profile._verified(path), "text": raw.decode("utf-8")}[change]
        _raises(V2_FILE + path, lambda: profile.check_older_bytes(dict(older, **{path: other})))


# V3, the Linux release condition -------------------------------------------------------------------------------------

V3_PAGE = "MET-PERF-055 V3 the Linux release condition has its reviewed bytes and its rule on a proof once"
V3_OLDER = "MET-PERF-055 V3 the older page on Linux readiness keeps its bytes"


@pytest.mark.parametrize("change", ["byte", "older_page", "bytearray", "text", "rule_missing", "rule_twice"])
def test_v3_the_release_condition_has_its_bytes_and_its_rule_once(change, monkeypatch):
    """The last two: the digest is made to fit, so the count of the rule alone refuses."""
    page, older = profile._verified(profile.CONDITION_PATH), profile._verified(profile.READINESS_PATH)
    assert profile.check_release_condition(page, older) is None and profile.validate_release_condition() is None
    rule = profile.CONDITION_RULE
    given = {"byte": page + b"\n", "older_page": older, "bytearray": bytearray(page), "text": page.decode("utf-8"),
             "rule_missing": page.replace(rule, b""), "rule_twice": page + rule + b"\n"}[change]
    if change.startswith("rule_"):
        monkeypatch.setattr(profile, "ERA_SHA256", {**profile.ERA_SHA256, profile.CONDITION_PATH: _sha(given)})
    _raises(V3_PAGE, lambda: profile.check_release_condition(given, older))


@pytest.mark.parametrize("change", ["byte", "new_page", "bytearray", "text"])
def test_v3_the_older_page_keeps_its_bytes(change):
    page, older = profile._verified(profile.CONDITION_PATH), profile._verified(profile.READINESS_PATH)
    given = {"byte": older + b"\n", "new_page": page, "bytearray": bytearray(older), "text": older.decode("utf-8")}[change]
    _raises(V3_OLDER, lambda: profile.check_release_condition(page, given))


def test_v3_the_page_says_what_the_contract_rules():
    """The four packets, the packet that takes the place of one, and that no Linux PASS is claimed; the packet's own contracts name the
    older page's lines, which still stand there."""
    page, older = (profile._verified(path).decode("utf-8") for path in (profile.CONDITION_PATH, profile.READINESS_PATH))
    assert all(name in page for name in ("CONF-LINUX-001", "CTRL-INTEGRATE-001", "MODEL-001", "EXEC-001", "RUN-001"))
    entry, = [text for text in _packet(profile.NEW_PACKET)["contracts"] if text.startswith("Reviewed successor of one rule: ")]
    assert profile.CONDITION_PATH in entry and profile.READINESS_PATH + ", lines 27 to 34, whose bytes stay" in entry
    assert entry.endswith("no Linux PASS is claimed.")
    assert all(name in "\n".join(older.split("\n")[26:34]) for name in ("CTRL-INTEGRATE-001", "MODEL-001", "EXEC-001", "RUN-001"))


# P1 and P2, the products: their pinned bytes, frozen facts and key order -------------------------------------------

PRODUCT_DIGEST_MESSAGE = "the product's bytes equal its pinned digest: "
PRODUCT_FACTS_MESSAGE = "the product's facts are the frozen ones: "
KEY_ORDER_MESSAGE = "a product keeps its predecessor's key order"


def _one_byte(raw):
    """raw with its last byte changed."""
    return raw[:-1] + (b"\n" if raw[-1:] != b"\n" else b" ")


def _raw(name):
    return profile._verified("task-packets/%s.yaml" % name)


def _product(name):
    return profile.safe_load(_raw(name))


@pytest.mark.parametrize("name", PRODUCTS)
@pytest.mark.parametrize("change", ["one_byte_changed", "byte_appended", "truncated", "not_bytes", "bytearray",
                                    "the_comparator"])
def test_p1_a_products_bytes_equal_the_pinned_digest(name, change):
    raw = _raw(name)
    assert profile.check_product_bytes(name, raw) is None
    mutant = {"one_byte_changed": _one_byte(raw), "byte_appended": raw + b" ", "truncated": raw[:-1],
              "not_bytes": raw.decode("utf-8"), "bytearray": bytearray(raw),
              "the_comparator": _raw(COMPARATOR[name])}[change]
    _raises(PRODUCT_DIGEST_MESSAGE + name, lambda: profile.check_product_bytes(name, mutant))


FACT_CHANGES = {     # one change of a product's packet for each clause of the check
    "id": lambda packet: packet.update(id=packet["id"] + "B"),
    "repository": lambda packet: packet.update(repository="mas-harness-model-plane"),
    "branch": lambda packet: packet.update(branch=packet["branch"] + "-2"),
    "predecessors_changed": lambda packet: packet.update(predecessors=["MET-001"]),
    "predecessors_added": lambda packet: packet["predecessors"].append("MET-001"),
    "allowed_added": lambda packet: packet["allowedPaths"].append("docs/extra.md"),
    "allowed_dropped": lambda packet: packet["allowedPaths"].pop(),
    "allowed_reordered": lambda packet: packet["allowedPaths"].reverse(),
    "argv_dropped": lambda packet: packet["offlineAcceptanceCommands"].pop(),
    "argv_reordered": lambda packet: packet["offlineAcceptanceCommands"].reverse(),
    "prefetch_added": lambda packet: packet["prefetchCommands"].append(["make", "prefetch"]),
    "warm_source": lambda packet: packet.update(warmSourceAccess="ALLOWED"),
    "source_reuse": lambda packet: packet.update(sourceReuse=["x"]),
    "main_pin_dropped": lambda packet: packet.update(contracts=[
        text.replace(pin, pin[:8]) for text in packet["contracts"] for pin in profile.PRODUCT_PINS[packet["id"]]]),
    "contracts_an_object": lambda packet: packet.update(contracts={" ".join(packet["contracts"]): 1}),
    "another_name_in_front": lambda packet: packet["contracts"].insert(0, "Another base: %s." % ("0" * 40)),
}


@pytest.mark.parametrize("name", PRODUCTS)
@pytest.mark.parametrize("change", [*FACT_CHANGES, "not_dict"])
def test_p1_a_products_facts_are_the_frozen_ones(name, change):
    packet = _product(name)
    assert profile.check_product_facts(name, packet) is None
    if change == "not_dict":
        packet = [packet]
    else:
        FACT_CHANGES[change](packet)
        assert packet != _product(name)
    _raises(PRODUCT_FACTS_MESSAGE + name, lambda: profile.check_product_facts(name, packet))


def test_p1_the_frozen_facts_are_the_contracts():
    assert dict(profile.PRODUCT_PINS) == {
        "KN-TRANSPORT-001A": ("2056405d747f10bcea36f089fcd6f2de474b3ee5",),
        "CTRL-SQL-FIX-001": ("ad2146b7886deeefa7b1190f25510f36777cf6fb",),
        "TRUST-SQL-FIX-001": ("50f4e07b84965d7e02d39d3ace64647cfd96e3ff",),
    }
    assert {name: _product(name)["predecessors"] for name in PRODUCTS} == PREDECESSORS
    assert {name: list(facts["predecessors"]) for name, facts in profile.PRODUCT_FACTS.items()} == PREDECESSORS
    assert [len(_product(name)["offlineAcceptanceCommands"]) for name in PRODUCTS] == [4, 28, 5]
    assert {name: _product(name)["prefetchCommands"] for name in PRODUCTS} == {
        "KN-TRANSPORT-001A": [],
        "CTRL-SQL-FIX-001": [],
        "TRUST-SQL-FIX-001": [],
    }


@pytest.mark.parametrize("name", PRODUCTS)
@pytest.mark.parametrize("change", ["swapped", "key_added", "key_dropped", "not_dict"])
def test_p2_a_product_keeps_its_predecessors_key_order(name, change):
    packet, base = _product(name), _product(profile.KEY_ORDER_BASE[name])
    assert dict(profile.KEY_ORDER_BASE) == COMPARATOR
    assert profile.check_key_order(packet, base) is None
    keys = list(packet)
    if change == "swapped":
        packet = {key: packet[key] for key in (keys[1], keys[0], *keys[2:])}
    elif change == "key_added":
        packet = dict(packet, extraKey=1)
    elif change == "key_dropped":
        packet = {key: packet[key] for key in keys[:-1]}
    else:
        packet = [packet]
    _raises(KEY_ORDER_MESSAGE, lambda: profile.check_key_order(packet, base))


def test_p2_both_packets_are_objects_by_type():
    """Slot 322's content review, C10-N1: a list of the comparator's keys gives the same keys in the same order; its type refuses it."""
    for name in PRODUCTS:
        packet, base = _product(name), _product(profile.KEY_ORDER_BASE[name])
        assert list(packet) == list(list(base))
        _raises(KEY_ORDER_MESSAGE, lambda: profile.check_key_order(packet, list(base)))


# P3, this packet's paths and the plans -----------------------------------------------------------------------------

OWN_PATHS_MESSAGE = "the meta packet's allowedPaths names every product"
PLAN_MESSAGE = "the plan differs from the base by exactly its named new lines: "
OWN_ITEM_MESSAGE = "this repository's plan holds the MET-PERF-055 item once, naming every product"


@pytest.mark.parametrize("change", [*PRODUCTS, "not_dict"])
def test_p3_the_meta_packets_allowed_paths_name_every_product(change):
    packet = _packet(profile.NEW_PACKET)
    assert profile.check_own_paths(packet) is None
    if change == "not_dict":
        packet = [packet]
    else:
        packet["allowedPaths"].remove("task-packets/%s.yaml" % change)
    _raises(OWN_PATHS_MESSAGE, lambda: profile.check_own_paths(packet))


@pytest.mark.parametrize("change", ["text", "tuple", "object", "none"])
def test_p3_the_allowed_paths_are_a_list_by_type(change):
    """A text that holds the products' paths answers "in" as a list does; it is refused by its type."""
    packet = _packet(profile.NEW_PACKET)
    paths = packet["allowedPaths"]
    value = {"text": "\n".join(paths), "tuple": tuple(paths), "object": dict.fromkeys(paths), "none": None}[change]
    assert change == "none" or all("task-packets/%s.yaml" % name in value for name in PRODUCTS)
    _raises(OWN_PATHS_MESSAGE, lambda: profile.check_own_paths(dict(packet, allowedPaths=value)))


def _plan_mutant(name, change):
    raw, place = profile._verified(PLAN[name]), PLACE[name]
    lines = raw.splitlines(keepends=True)
    if change == "not_bytes":
        return raw.decode("utf-8")
    if change == "bytearray":
        return bytearray(raw)
    if change == "base_bytes":
        return profile._undo_this_layer(PLAN[name], raw)
    if change == "item_changed":
        lines[place - 1] = lines[place - 1][:-1] + b" \n"
    elif change == "item_with_a_carriage_return":
        lines[place - 1] = lines[place - 1][:-1] + b"\r\n"
    elif change == "item_missing":
        del lines[place - 1]
    elif change == "item_twice":
        lines.insert(place, lines[place - 1])
    elif change == "item_one_line_down":
        lines[place - 1], lines[place] = lines[place], lines[place - 1]
    elif change == "item_at_the_end":
        lines.append(lines.pop(place - 1))
    elif change == "base_line_changed":
        lines[0] = lines[0][:-1] + b" \n"
    elif change == "line_added":
        lines.append(b"x\n")
    else:
        lines.pop()
    return b"".join(lines)


@pytest.mark.parametrize("name", PRODUCTS)
@pytest.mark.parametrize("change", ["item_changed", "item_with_a_carriage_return", "item_missing", "item_twice",
                                    "item_one_line_down", "item_at_the_end", "base_line_changed", "line_added",
                                    "line_dropped", "base_bytes", "not_bytes", "bytearray"])
def test_p3_a_plan_is_the_base_plus_its_one_item(name, change):
    path, raw = PLAN[name], profile._verified(PLAN[name])
    assert list(profile.PLAN_PATHS) == list(profile.PLAN_TEXTS) == list(profile.PLAN_BASE_SHA256) == list(PLAN.values())
    assert profile.check_plan(path, raw) is None
    mutant = _plan_mutant(name, change)
    assert mutant != raw or type(mutant) is not bytes
    _raises(PLAN_MESSAGE + path, lambda: profile.check_plan(path, mutant))


@pytest.mark.parametrize("name", PRODUCTS)
def test_p3_the_item_stands_at_its_place(name):
    path = PLAN[name]
    now = profile._verified(path).splitlines(keepends=True)
    base = profile._undo_this_layer(path, profile._verified(path)).splitlines(keepends=True)
    rows = profile.PLAN_TEXTS[path]
    assert [(first, count, text) for first, count, _digest, text in rows] == [(PLACE[name], 1, ""), *([(PLACE[name] + 1, 2, "")] if path == PLAN04 else [])]
    assert _sha(b"".join(base)) == profile.PLAN_BASE_SHA256[path]
    added = sum(count for _first, count, _digest, _text in rows)
    assert now[:PLACE[name] - 1] + now[PLACE[name] - 1 + added:] == base and now[PLACE[name] - 1].startswith(ITEM[name])
    number = int(ITEM[name].split(b".")[0])
    assert now[PLACE[name] - 2].startswith(b"%d. `" % (number - 1))


@pytest.mark.parametrize("change", ["byte", "missing", "a_line_missing", "twice", "before_the_item", "in_another_plan"])
def test_p3_issue_317s_paragraph_stands_behind_the_item(change):
    name, = [n for n in PRODUCTS if PLAN[n] == PLAN04]
    path, raw, at = PLAN04, profile._verified(PLAN04), PLACE[name]
    lines = raw.splitlines(keepends=True)
    head, item, text, rest = lines[:at - 1], lines[at - 1:at], lines[at:at + 2], lines[at + 2:]
    assert text[0] == b"\n" and b"CTRL-STATUS-HONEST-001" in text[1] and _sha(b"".join(text)) == profile.PLAN_TEXTS[path][1][2]
    assert ("sha256 `%s`" % _sha(profile.reviewed_bytes("task-packets/CTRL-STATUS-HONEST-001.yaml"))).encode() in text[1]
    if change == "in_another_plan":
        path = next(PLAN[n] for n in PRODUCTS if PLAN[n] != PLAN04)
        given = profile._verified(path) + b"".join(text)
    else:
        given = b"".join([*head, *{"byte": [*item, *text[:-1], text[-1][:-1] + b" \n"], "missing": item, "a_line_missing": [*item, *text[1:]],
                                   "twice": [*item, *text, *text], "before_the_item": [*text, *item]}[change], *rest])
    _raises(PLAN_MESSAGE + path, lambda: profile.check_plan(path, given))


@pytest.mark.parametrize("change", ["item_changed", "item_missing", "item_twice", *PRODUCTS, "carriage_return", "not_bytes",
                                    "bytearray"])
def test_p3_this_repositorys_plan_holds_the_meta_item_once(change):
    raw = profile._verified(PLAN00)
    assert profile.check_own_plan_item(raw) is None
    item = next(line for line in raw.splitlines(keepends=True) if line.startswith(profile.OWN_ITEM_PREFIX))
    if change in ("not_bytes", "bytearray"):
        mutant = raw.decode("utf-8") if change == "not_bytes" else bytearray(raw)
    else:
        new = {"item_changed": item[:-1] + b" \n", "item_missing": b"", "item_twice": item + item,
               "carriage_return": item[:-1] + b"\r\n"}.get(change, item.replace(change.encode("utf-8"), b"X-001"))
        assert raw.count(item) == 1 and new != item
        mutant = raw.replace(item, new, 1)
    _raises(OWN_ITEM_MESSAGE, lambda: profile.check_own_plan_item(mutant))


@pytest.mark.parametrize("change", ["none", "number", "lines"])
def test_p3_a_plan_that_is_no_bytes_is_refused(change):
    value = {"none": None, "number": 1, "lines": profile._verified(PLAN00).split(b"\n")}[change]
    _raises(OWN_ITEM_MESSAGE, lambda: profile.check_own_plan_item(value))


@pytest.mark.parametrize("change", ["no_rider", "second_rider", "rider_not_last", "brief_byte", "other_entry", "series",
                                    "kind", "path", "digest", "version", "rider_member_added", "not_bytes", "not_json",
                                    "not_dict", "briefs_not_a_list", "briefs_missing", "brief_not_bytes",
                                    "given_not_a_dict", "member_twice", "deep"])
def test_p4_the_registry_differs_from_the_base_by_the_one_rider(change):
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
        member, value = {"series": ("series", "MET-PERF-055/contract"), "kind": ("kind", "CONTRACT"),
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
    _raises(P4_MESSAGE, lambda: profile.check_registry(mutant, briefs))


@pytest.mark.parametrize("version", ["1", "true", "1.0"])
def test_p4_the_riders_version_is_an_integer_by_type(version):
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
        _raises(P4_MESSAGE, lambda: profile.check_registry(written, briefs))


# P5, ownership: the base's raw count and the three of the closed list; the closer takes these alone; the chain closes all -----

OWNERSHIP_MESSAGE = "the products add exactly the three listed ownership diagnostics: 165, none other naming one"
DISPATCH_MESSAGE = "the dispatch chain closes every ownership diagnostic"
PAIRS_MESSAGE = "the closed list keys two pair messages and one Makefile message by the three listed packets"
POSITION_MESSAGE = "close_checkpoint_off_guest_findings is the outermost closer of validate_dispatch_ownership"
PARTNER, PAIRED, SINGLE = "CTRL-INTEGRATE-001", "CTRL-SQL-FIX-001", "KN-TRANSPORT-001A"
MAKEFILE = "product packet %s may not share bootstrap-owned Makefile"


def _ownership():
    from scripts.validate_packet_ownership import validate_packet_ownership
    # the era bridge, generic: this layer's counts hold without the product packets of every newer layer on its successor route
    newer, layer = set(), getattr(profile, "successor", None)
    while layer is not None:
        newer.update(getattr(layer, "PRODUCT_PACKETS", ()))
        layer = getattr(layer, "successor", None)
    return lambda packets: validate_packet_ownership({name: packet for name, packet in packets.items() if name not in newer})


def _dispatch():
    from scripts.validate_conformance_reference_measurement import validate_dispatch_ownership
    return validate_dispatch_ownership


def _listed():
    return json.loads(profile._verified(profile.PAIRS_PATH))


@pytest.mark.parametrize("change", [*PRODUCTS, "listed_missing", "listed_twice", "count_extra", "count_short", "not_list", "not_str"])
def test_p5_the_products_add_exactly_the_three_listed_diagnostics(change):
    live, messages = _ownership()(_chain_packets()), profile.listed_messages()
    assert len(live) == profile.OWNERSHIP_COUNT == 165 and len(messages) == len(set(messages)) == 3
    others = [item for item in live if item not in messages]
    assert len(others) == 162 and not [item for item in others if any(name in item for name in PRODUCTS)]
    assert sorted(item for item in live if any(name in item for name in PRODUCTS)) == sorted(messages)
    assert profile.check_ownership(live) is None
    mutant = {"listed_missing": [item for item in live if item != messages[0]] + ["a probe diagnostic naming no product"],
              "listed_twice": [item for item in live if item != others[0]] + [messages[0]],
              "count_extra": live + ["a probe diagnostic naming no product"], "count_short": [item for item in live if item != others[0]],
              "not_list": tuple(live), "not_str": [item for item in live if item != others[0]] + [1]}.get(
                  change, [item for item in live if item != others[0]] + ["packet %s overlaps a test probe" % change])
    _raises(OWNERSHIP_MESSAGE, lambda: profile.check_ownership(mutant))


@pytest.mark.parametrize("closed", [["x"], None, ("x",)])
def test_p5_the_dispatch_chain_closes_everything(closed):
    assert _dispatch()(_chain_packets()) == []
    assert profile.check_dispatch(_dispatch()(_chain_packets())) is None
    _raises(DISPATCH_MESSAGE, lambda: profile.check_dispatch(closed))


@pytest.mark.parametrize("text, found", [
    ("KN-TRANSPORT-001", False), ("KN-TRANSPORT-001A", True), ("KN-TRANSPORT-001AB", False), ("KN-TRANSPORT-001A2", False),
    ("XKN-TRANSPORT-001A", False), ("X-KN-TRANSPORT-001A", False), ("KN-TRANSPORT-001A-2", True), ("the KN-TRANSPORT-001A.", True),
    ("KN-TRANSPORT-001AB, KN-TRANSPORT-001A", True), ("", False)])
def test_p5_a_product_is_named_by_its_whole_id(text, found):
    assert profile._named(SINGLE, text) is found


def test_p5_the_exit_packet_answers_in_the_conformance_repository_too():
    """Slot 322's content review, C4-F1: with `make campaign` alone, a generic target there, the packet's own message still comes."""
    packets, name = _chain_packets(), "CTRL-EXIT-001"
    packets[name] = dict(packets[name], repository="mas-harness-conformance-labs", offlineAcceptanceCommands=[["make", "campaign"]])
    assert "CTRL-EXIT-001 must target mas-harness-control-plane" in _ownership()(packets)


LIST_CHANGES = {     # one change of the closed list for each clause of its check
    "member_added": lambda record: record.update(extra=1),
    "member_dropped": lambda record: record.pop("rule"),
    "pair_dropped": lambda record: record["pairs"].pop(),
    "pair_twice": lambda record: record["pairs"].__setitem__(1, deepcopy(record["pairs"][0])),
    "pair_other_digest": lambda record: record["pairs"][0]["packets"][1].update(sha256="0" * 64),
    "pair_other_packet": lambda record: record["pairs"][0]["packets"][0].update(id="CTRL-INTEGRATE-002"),
    "pair_other_order": lambda record: record["pairs"][0]["packets"].reverse(),
    "pair_other_path": lambda record: record["pairs"][0]["overlap"].__setitem__(1, "docs/elsewhere.md"),
    "pair_third_path": lambda record: record["pairs"][0]["overlap"].append("docs/elsewhere.md"),
    "pair_other_message": lambda record: record["pairs"][0].update(message=record["pairs"][0]["message"] + " "),
    "a_product_supersedes": lambda record: record["pairs"][0]["reason"].update(successorOfSuperseded=PAIRED),
    "pair_member_added": lambda record: record["pairs"][0].update(extra=1),
    "reason_is_text": lambda record: record["pairs"][0].update(reason="a plain text"),
    "reason_empty": lambda record: record["pairs"][0].update(reason={}),
    "reason_member_dropped": lambda record: record["pairs"][0]["reason"].pop("ruling"),
    "reason_member_no_text": lambda record: record["pairs"][0]["reason"].update(ruling=None),
    "single_member_added": lambda record: record["singles"][0].update(extra=1),
    "single_reason_is_text": lambda record: record["singles"][0].update(reason="a plain text"),
    "rule_no_text": lambda record: record.update(rule={}),
    "semantics_empty": lambda record: record.update(noPredecessorSemantics=""),
    "single_dropped": lambda record: record["singles"].pop(),
    "single_twice": lambda record: record["singles"].append(deepcopy(record["singles"][0])),
    "single_other_packet": lambda record: record["singles"][0].update(message=MAKEFILE % "KN-DATA-002"),
    "single_keyed_by_another": lambda record: record["singles"][0]["packets"][0].update(id=PAIRED),
    "single_other_digest": lambda record: record["singles"][0]["packets"][0].update(sha256="0" * 64),
    "other_counts": lambda record: record["counts"].update({SINGLE + " Makefile": 2}),
    "other_number": lambda record: record.update(closes=4),
    "a_count_is_true": lambda record: record["counts"].update({SINGLE + " Makefile": True}),
    "a_count_is_a_float": lambda record: record["counts"].update({PARTNER + " x " + PAIRED: 2.0}),
    "a_count_more": lambda record: record["counts"].update({SINGLE + " LICENSE": 0}),
    "closes_is_a_float": lambda record: record.update(closes=3.0),
    "base_is_a_float": lambda record: record.update(baseDiagnostics=162.0),
    "live_is_a_float": lambda record: record.update(liveDiagnosticsWithProducts=165.0),
    "pair_packet_member_added": lambda record: record["pairs"][0]["packets"][0].update(extra=1),
    "single_packet_member_added": lambda record: record["singles"][0]["packets"][0].update(extra=1),
    "overlap_is_text": lambda record: record["pairs"][0].update(overlap="ab", message=profile.PAIR_MESSAGE % (PARTNER, PAIRED, "a", "b")),
}


@pytest.mark.parametrize("change", [*LIST_CHANGES, "not_dict"])
def test_p5_the_closed_list_keys_three_exact_messages(change):
    record = _listed()
    assert profile.check_pairs(record) is None
    assert len(record["pairs"]) == 2 and [entry["message"] for entry in record["singles"]] == [MAKEFILE % SINGLE]
    assert dict(profile.PAIR_PACKETS) == {name: _sha(profile._verified("task-packets/" + name + ".yaml")) for name in (PARTNER, PAIRED, SINGLE)}
    if change == "not_dict":
        record = [record]
    else:
        LIST_CHANGES[change](record)
        assert json.dumps(record) != json.dumps(_listed())     # as texts: true equals 1, and 3.0 equals 3
    _raises(PAIRS_MESSAGE, lambda: profile.check_pairs(record))


OUTER, INNER = "close_checkpoint_off_guest_findings(packets, ", "close_chain_order_guest_findings(packets, "
DISPATCH_DEF = "def validate_dispatch_ownership(packets):\n"
DISPATCH_REFUSAL = '        return errors + ["missing or changed closed reference/candidate dispatch"]\n'


def _outer_call(text, end):
    """The text with the outermost closer's last bracket replaced by end."""
    line = next(row for row in text.split("\n") if OUTER + INNER in row)
    assert line.endswith(")") and text.count(line) == 1
    return text.replace(line, line[:-1] + end)


POSITION_CHANGES = {
    "inner": lambda text: text.replace(OUTER + INNER, INNER + OUTER),
    "missing": lambda text: text.replace(OUTER + INNER, "(" + INNER),
    "twice": lambda text: text.replace(OUTER + INNER, OUTER + OUTER + INNER).replace("errors))", "errors)))", 1),
    "a_third_argument": lambda text: _outer_call(text, ", errors)"),
    "a_keyword": lambda text: _outer_call(text, ", more=errors)"),
    "called_elsewhere": lambda text: text + "\n\nprobe = close_checkpoint_off_guest_findings({}, [])\n",
    "other_inner": lambda text: text.replace(OUTER + INNER, OUTER + "close_bootstrap_transport_dispatch(packets, "),
    "not_python": lambda text: text + "\nreturn (\n",
    "an_early_return": lambda text: text.replace(DISPATCH_DEF, DISPATCH_DEF + "    return []\n"),
    "an_early_bare_return": lambda text: text.replace(DISPATCH_DEF, DISPATCH_DEF + "    if not packets:\n        return\n"),
    "the_refusal_is_silent": lambda text: text.replace(DISPATCH_REFUSAL, "        return errors\n"),
    "the_refusal_drops_the_findings": lambda text: text.replace(DISPATCH_REFUSAL, DISPATCH_REFUSAL.replace("errors + ", "")),
}


@pytest.mark.parametrize("change", [*POSITION_CHANGES, "not_bytes"])
def test_p5_the_closer_is_the_outermost_call_of_the_dispatch_chain(change):
    raw = profile._verified(profile.CHAIN_PATH)
    text = raw.decode("utf-8")
    assert profile.check_closer_position(raw) is None
    assert text.count(OUTER + INNER) == text.count(DISPATCH_DEF) == text.count(DISPATCH_REFUSAL) == 1
    mutant = text if change == "not_bytes" else POSITION_CHANGES[change](text).encode("utf-8")
    assert mutant != raw
    _raises(POSITION_MESSAGE, lambda: profile.check_closer_position(mutant))


def test_p5_the_closer_removes_exactly_the_three():
    packets, live = _chain_packets(), _ownership()(_chain_packets())
    closed = profile.close_checkpoint_off_guest_findings(packets, live)
    assert closed == [item for item in live if item not in profile.listed_messages()] and len(closed) == 162


@pytest.mark.parametrize("change", ["errors_not_list", "errors_none", "error_not_str", "message_absent", "message_twice", "single_absent", "single_twice",
                                    "second_application", "listed_packet_missing", *("parsed_" + name for name in (PARTNER, PAIRED, SINGLE)),
                                    *("bytes_" + name for name in (PARTNER, PAIRED, SINGLE)), "other_list", "packets_not_dict"])
def test_p5_the_closer_refuses_and_keeps_every_error(change, monkeypatch):
    """The closer's own refusals: each returns every error and its refusal: "diagnostic list", "exact closed list",
    "exact listed packet", "exact single checkpoint-off guest findings"."""
    packets, errors, messages = _chain_packets(), _ownership()(_chain_packets()), profile.listed_messages()
    reader = profile.reviewed_bytes
    if change == "errors_not_list":
        errors = tuple(errors)
    elif change == "errors_none":
        assert profile.close_checkpoint_off_guest_findings(packets, None) == ["None", "missing or changed closed checkpoint-off guest dispatch"]
        return
    elif change == "error_not_str":
        errors = [*errors, 1]
    elif change in ("message_absent", "single_absent"):
        errors = [item for item in errors if item != messages[0 if change == "message_absent" else -1]]
    elif change in ("message_twice", "single_twice"):
        errors = [*errors, messages[0 if change == "message_twice" else -1]]
    elif change == "second_application":
        errors = profile.close_checkpoint_off_guest_findings(packets, errors)
    elif change == "listed_packet_missing":
        packets.pop(PAIRED)
    elif change == "packets_not_dict":
        packets = list(packets.items())
    elif change.startswith("parsed_"):
        packets[change[7:]]["objective"] = str(packets[change[7:]]["objective"]) + " probe"
    else:
        path = profile.PAIRS_PATH if change == "other_list" else "task-packets/" + change[6:] + ".yaml"
        monkeypatch.setattr(profile, "reviewed_bytes", lambda name: reader(name) + (b"\n" if name == path else b""))
    assert profile.close_checkpoint_off_guest_findings(packets, errors) == [*errors, "missing or changed closed checkpoint-off guest dispatch"]


@pytest.mark.parametrize("change", ["no_text", "deep", "generator", "a_text", "another_error_class"])
def test_p5_the_closer_hands_no_error_on(change):
    """Slot 321's content review, C4-F1: a value whose text fails, a value nested too deep for its text, and an error of a class
    that no line names: each ends in the closer's refusal. What is no list and no tuple is told in one line."""
    def fails(_self):
        raise RuntimeError("no text, no members")

    Mute, Broken = type("Mute", (), {"__str__": fails}), type("Broken", (dict,), {"items": fails})
    packets, live = _chain_packets(), _ownership()(_chain_packets())
    refusal = "missing or changed closed checkpoint-off guest dispatch"
    if change == "another_error_class":
        packets[PAIRED] = Broken(packets[PAIRED])
        with pytest.raises(RuntimeError):
            profile.canonical(packets[PAIRED])
        assert profile.close_checkpoint_off_guest_findings(packets, live) == [*live, refusal]
        return
    deep = {}
    for _ in range(100_000):
        deep = {"a": deep}
    findings = (item for item in live)
    value, line = {"no_text": (Mute(), "diagnostics that give no text"), "deep": (deep, "diagnostics that give no text"),
                   "generator": (findings, str(findings)), "a_text": ("one finding", "one finding")}[change]
    assert profile.close_checkpoint_off_guest_findings(packets, value) == [line, refusal]


def _overlapping(packets, name, new_id):
    """A new packet of the product's repository, ordered after nothing, that shares one of the product's paths."""
    return dict(deepcopy(packets[name]), id=new_id, branch="codex/" + new_id.lower(), predecessors=[], allowedPaths=[packets[name]["allowedPaths"][0]])


@pytest.mark.parametrize("change", ["a_third_packet_overlaps", "one_more_pair", "another_packet_and_the_makefile", "the_products_makefile_again"])
def test_p5_a_finding_outside_the_list_stays(change):
    """Slot 279's first condition, CL-1: the ownership rule still fires for everything outside the list, and the closer lets every new
    finding stand, also one on a listed packet or on the Makefile."""
    packets, base = _chain_packets(), _ownership()(_chain_packets())
    if change == "a_third_packet_overlaps":
        packets["CTRL-099"] = _overlapping(packets, PAIRED, "CTRL-099")
    elif change == "one_more_pair":
        packets[PAIRED]["allowedPaths"] = [*packets[PAIRED]["allowedPaths"], next(
            path for path in packets[PARTNER]["allowedPaths"] if path not in packets[PAIRED]["allowedPaths"] and path.startswith("apps/"))]
    elif change == "another_packet_and_the_makefile":
        packets["KN-099"] = dict(_overlapping(packets, SINGLE, "KN-099"), allowedPaths=["Makefile"], predecessors=[SINGLE])
    raw = _ownership()(packets)
    if change == "the_products_makefile_again":
        raw = [*raw, MAKEFILE % "KN-DATA-002"]
    new = [item for item in raw if item not in base]
    result = profile.close_checkpoint_off_guest_findings(packets, raw)
    assert new and all(item in result for item in new)
    if change == "one_more_pair":     # the listed packet is no longer its own bytes: the closer refuses as a whole
        assert result == [*raw, "missing or changed closed checkpoint-off guest dispatch"]
    else:
        assert result == [item for item in raw if item not in profile.listed_messages()] and len(result) == 162 + len(new)


# P9, the named exception for the product whose predecessor is published and will not be built -----------------------------------------

EXCEPTION_MESSAGE = "the contracts hold the named exception as an entry of its own, whole and once, or none if none is needed"
UNBUILT = {     # the products that name such a predecessor, and which
    "KN-TRANSPORT-001A": "KN-TRANSPORT-001",
}


@pytest.mark.parametrize("change", ["missing", "twice", "inside_another_entry", "cut_short", "added", "added_in_small_letters", "added_in_capitals",
                                    "text", "an_entry_is_no_text", "tuple", "not_dict"])
def test_p9_the_named_exception_stands_in_the_contracts_once(change):
    packet, sentence, mark = _packet(profile.NEW_PACKET), profile.NAMED_EXCEPTION, profile.EXCEPTION_MARK
    assert profile.check_named_exception(packet) is None
    entries = packet["contracts"]
    rest = [entry for entry in entries if mark not in entry]
    assert [entry for entry in entries if mark in entry] == [sentence][:len(UNBUILT)]
    assert all("%s names %s" % pair in sentence for pair in UNBUILT.items()) and all(
        PREDECESSORS[name] == [earlier] == [COMPARATOR[name]] for name, earlier in UNBUILT.items())
    contracts = {"missing": rest, "twice": [*entries, sentence], "inside_another_entry": [*rest, "One word more. " + sentence],
                 "cut_short": [*rest, sentence[:-1]], "added": [*entries, mark + " on main: another one."], "text": "\n".join(entries),
                 "an_entry_is_no_text": [*entries, 1], "tuple": tuple(entries), "added_in_small_letters": [*entries, mark.lower() + " on main: another one."],
                 "added_in_capitals": [*entries, "ONE WORD MORE. " + mark.upper()]}.get(change)
    given = list(packet.items()) if change == "not_dict" else dict(packet, contracts=contracts)
    _raises(EXCEPTION_MESSAGE, lambda: profile.check_named_exception(given))


# P6, one added YAML per repository and one YAML per product branch ------------------------------------------------

REPOSITORY_MESSAGE = "one added YAML per repository"
BRANCH_MESSAGE = "exactly one YAML carries each product's branch"


@pytest.mark.parametrize("change", ["meta_repository", "duplicate_repository", *PRODUCTS, "meta_missing", "not_dict"])
def test_p6_one_added_yaml_per_repository(change):
    packets = _chain_packets()
    assert profile.check_one_per_repository(packets) is None
    assert dict(profile.ADDED_REPOSITORIES) == {
        "MET-PERF-055": "Harness-Engineering",
        "KN-TRANSPORT-001A": "mas-harness-knowledge-plane",
        "CTRL-SQL-FIX-001": "mas-harness-control-plane",
        "TRUST-SQL-FIX-001": "mas-harness-trust-plane",
    }
    if change == "not_dict":
        packets = list(packets)
    elif change == "meta_repository":
        packets[profile.NEW_PACKET]["repository"] = "mas-harness-operator"
    elif change == "duplicate_repository":
        packets[FIRST]["repository"] = [packets[name]["repository"] for name in (profile.NEW_PACKET, *PRODUCTS[1:])][-1]
    else:
        packets.pop(profile.NEW_PACKET if change == "meta_missing" else change)
    _raises(REPOSITORY_MESSAGE, lambda: profile.check_one_per_repository(packets))


@pytest.mark.parametrize("name", PRODUCTS)
@pytest.mark.parametrize("change", ["second_yaml", "branch_moved", "not_dict"])
def test_p6_one_yaml_carries_each_products_branch(name, change):
    packets = _chain_packets()
    assert profile.check_branch_unique(packets) is None
    assert dict(profile.PRODUCT_BRANCH) == {product: packets[product]["branch"] for product in PRODUCTS}
    if change == "second_yaml":
        packets[COMPARATOR[name]]["branch"] = packets[name]["branch"]
    elif change == "branch_moved":
        packets[name]["branch"] = "codex/elsewhere"
    else:
        packets = list(packets)
    _raises(BRANCH_MESSAGE, lambda: profile.check_branch_unique(packets))


# P7, the productComparators pins and the inheritance predicate; F9's list-packet vector ---------------------------

COMPARATORS_MESSAGE = "productComparators pins each product's comparator"
INHERITANCE_MESSAGE = "the product keeps every command of its comparator, its last predecessor, in order: "


@pytest.mark.parametrize("change", ["an_earlier_packet", "wrong_sha", "extra_key", *PRODUCTS, *["the_other_order"] * (len(PRODUCTS) - 1),
                                    "packet_key_dropped", "not_dict"])
def test_p7_product_comparators_pin_the_comparators(change):
    """The first case: another packet of the base, with its own true digest, which authority() itself lets pass."""
    value = {name: dict(pin) for name, pin in profile.authority()["productComparators"].items()}
    assert profile.check_comparators(value) is None
    assert {name: pin["packet"] for name, pin in value.items()} == COMPARATOR
    if change == "an_earlier_packet":
        value[FIRST] = {"packet": "CTRL-CLOSURE-001", "sha256": profile.authority()["baselinePackets"]["CTRL-CLOSURE-001"]}
    elif change == "wrong_sha":
        value[LAST]["sha256"] = "0" * 64
    elif change == "extra_key":
        value["CON-999"] = dict(value[LAST])
    elif change == "the_other_order":
        value = dict(reversed(value.items()))
    elif change == "packet_key_dropped":
        value[FIRST].pop("packet")
    elif change == "not_dict":
        value = [value]
    else:
        value.pop(change)
    _raises(COMPARATORS_MESSAGE, lambda: profile.check_comparators(value))


@pytest.mark.parametrize("name", PRODUCTS)
@pytest.mark.parametrize("change", ["dropped", "out_of_order", "edited", "other_repository", "predecessor_changed",
                                    "predecessor_added", "last_missing", "no_predecessor", "other_comparator"])
def test_p7_a_product_keeps_its_comparators_commands(name, change):
    """P7 by itself, so no other check answers first. Each command of the comparator is dropped, and each two neighbours are
    swapped, in turn. Another command in the product's list, before or behind them, is allowed here."""
    packet, comparator = _product(name), _product(COMPARATOR[name])
    assert profile.check_inheritance(name, packet, comparator) is None
    argv, kept = packet["offlineAcceptanceCommands"], comparator["offlineAcceptanceCommands"]
    for more in ([["one", "more"], *argv], [*argv, ["one", "more"]]):
        assert profile.check_inheritance(name, dict(packet, offlineAcceptanceCommands=more), comparator) is None
    places = [argv.index(command) for command in kept]
    assert places == sorted(set(places)) and len(places) == len(kept) > 1
    wrong = lambda **members: _raises(INHERITANCE_MESSAGE + name, lambda: profile.check_inheritance(
        name, dict(packet, **members), comparator))
    if change == "dropped":
        for place in places:
            wrong(offlineAcceptanceCommands=argv[:place] + argv[place + 1:])
    elif change == "out_of_order":
        for one, other in zip(places, places[1:]):
            swapped = list(argv)
            swapped[one], swapped[other] = argv[other], argv[one]
            wrong(offlineAcceptanceCommands=swapped)
    elif change == "edited":
        wrong(offlineAcceptanceCommands=[*argv[:places[0]], [*argv[places[0]], "x"], *argv[places[0] + 1:]])
    elif change == "other_repository":
        wrong(repository="mas-harness-model-plane")
    elif change == "predecessor_changed":
        names = packet["predecessors"]
        for place in range(len(names)):
            wrong(predecessors=[*names[:place], "MET-001", *names[place + 1:]])
    elif change == "predecessor_added":
        wrong(predecessors=[*packet["predecessors"], "MET-001"])
    elif change == "last_missing":
        wrong(predecessors=packet["predecessors"][:-1])
    elif change == "no_predecessor":
        wrong(predecessors=[])
    else:     # the product follows this comparator, but it is not the pinned one
        comparator = dict(comparator, id="MET-001")
        wrong(predecessors=[*packet["predecessors"][:-1], "MET-001"])


@pytest.mark.parametrize("name", PRODUCTS)
def test_p7_the_comparator_is_the_last_predecessor(name):
    """ERRATA-320 r3, E9: an earlier predecessor, read from the base with its true digest, is refused in the comparator's place,
    also where its commands stand in the product's list in order and only its place in the list of predecessors speaks
    against it, as for CTRL-SQL-FIX-001; TRUST-OBS-001 stands first for its paths only. So are the predecessors with the last
    two swapped."""
    packet, comparator, packets = _product(name), _product(COMPARATOR[name]), _chain_packets()
    names, record = packet["predecessors"], profile.authority()
    assert names == PREDECESSORS[name] and comparator["id"] == names[-1] == profile.COMPARATORS[name]["packet"]
    for earlier in names[:-1]:
        assert _sha(profile.reviewed_bytes("task-packets/" + earlier + ".yaml")) == record["baselinePackets"][earlier]
        assert packets[earlier]["repository"] == packet["repository"]
        _raises(INHERITANCE_MESSAGE + name, lambda: profile.check_inheritance(name, packet, packets[earlier]))
    if len(names) > 1:
        rows = iter(packet["offlineAcceptanceCommands"])
        kept = all(any(argv == row for row in rows) for argv in packets[names[-2]]["offlineAcceptanceCommands"])
        assert kept is (name == "CTRL-SQL-FIX-001")
        swapped = dict(packet, predecessors=[*names[:-2], names[-1], names[-2]])
        for given in (comparator, packets[names[-2]]):
            _raises(INHERITANCE_MESSAGE + name, lambda: profile.check_inheritance(name, swapped, given))


@pytest.mark.parametrize("name", PRODUCTS)
def test_p7_a_pin_is_an_object_by_type(name):
    """A pin written as a list of pairs makes the same object; it is refused by its type."""
    value = {key: dict(pin) for key, pin in profile.authority()["productComparators"].items()}
    value[name] = [list(pair) for pair in value[name].items()]
    assert dict(value[name]) == dict(profile.COMPARATORS[name])
    _raises(COMPARATORS_MESSAGE, lambda: profile.check_comparators(value))


@pytest.mark.parametrize("name", PRODUCTS)
def test_p7_a_comparator_without_commands_is_refused(name):
    packet, comparator = _product(name), _product(COMPARATOR[name])
    assert profile.check_inheritance(name, packet, comparator) is None
    for rows in ([], (), "", {}, None, tuple(comparator["offlineAcceptanceCommands"])):
        _raises(INHERITANCE_MESSAGE + name, lambda: profile.check_inheritance(name, packet, dict(comparator, offlineAcceptanceCommands=rows)))


@pytest.mark.parametrize("name", PRODUCTS)
def test_p7_refuses_a_list_packet_in_product_comparators(monkeypatch, name):
    """F9 (the authority's productComparators check): a pin whose packet is a list refuses as the authority's own
    'product comparators' refusal, never a TypeError. authority() itself reads the changed record."""
    record = json.loads(profile._checked_authority_raw())
    monkeypatch.setattr(profile, "parse", lambda raw: record)
    assert profile.authority() is record
    record["productComparators"][name]["packet"] = [COMPARATOR[name]]
    _raises("product comparators", profile.authority)


# P8, R6 and the chain-inheritance records --------------------------------------------------------------------------

RECORDS_MESSAGE = "R6 stays listed and the chain-inheritance records are at their pins"


@pytest.mark.parametrize("change", ["r6_dropped", "v3_rule_changed", "v3_record_missing", "base_tie_changed",
                                    "not_bytes"])
def test_p8_r6_and_the_chain_inheritance_records_stay(change):
    rule = profile._verified(profile.V2_RULE_PATH)
    records = {path: profile._verified(path) for path in profile.V3_RECORDS}
    assert profile.check_rule_records(rule, records) is None
    assert profile.V3_RECORDS == (BASE_TIE, CHAIN_RECORD, CHAIN_RULE)
    assert _sha(records[CHAIN_RULE]).startswith("ed2a4d41") and _sha(records[CHAIN_RECORD]).startswith("c0d33438")
    if change == "r6_dropped":
        record = json.loads(rule)
        record["refusals"] = [item for item in record["refusals"] if item != "R6"]
        rule = json.dumps(record).encode("utf-8")
    elif change == "v3_rule_changed":
        records[CHAIN_RULE] = _one_byte(records[CHAIN_RULE])
    elif change == "v3_record_missing":
        records.pop(CHAIN_RECORD)
    elif change == "base_tie_changed":
        records[BASE_TIE] = _one_byte(records[BASE_TIE])
    else:
        records[BASE_TIE] = records[BASE_TIE].decode("utf-8")
    _raises(RECORDS_MESSAGE, lambda: profile.check_rule_records(rule, records))


@pytest.mark.parametrize("rule", [b"[", b"[]", b"{}", b'{"refusals": 1}', b'{"refusals": ["R6"], "refusals": ["R6"]}', DEEP,
                                  None], ids=["not_json", "a_list", "no_refusals", "a_number", "member_twice", "deep", "no_bytes"])
def test_p8_a_malformed_rule_file_is_refused(rule):
    records = {path: profile._verified(path) for path in profile.V3_RECORDS}
    assert profile.check_rule_records(b'{"refusals": ["R6"]}', records) is None
    _raises(RECORDS_MESSAGE, lambda: profile.check_rule_records(rule, records))


@pytest.mark.parametrize("rule", [b'{"refusals": "R6"}', b'{"refusals": "xR6x"}', b'{"refusals": {"R6": 1}}', b'["refusals", "R6"]'],
                         ids=["a_text", "in_a_text", "an_object", "a_list"])
def test_p8_the_refusals_are_a_list_by_type(rule):
    records = {path: profile._verified(path) for path in profile.V3_RECORDS}
    _raises(RECORDS_MESSAGE, lambda: profile.check_rule_records(rule, records))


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


@pytest.mark.parametrize("change", ["files", "changed", "new"])
def test_e2_the_three_inputs_are_objects_by_type(change):
    """The same names in another type: each is refused by its type alone."""
    record = profile.authority()
    files = {path: profile._verified(path) for path in profile.BASE_FILES}
    given = {"files": files, "changed": dict(record["changedFiles"]), "new": dict(record["newFiles"])}
    given[change] = MappingProxyType(files) if change == "files" else list(given[change])
    _raises(E2_BYTES if change == "files" else E2_NAMED, lambda: profile.check_base_files(*given.values()))


@pytest.mark.parametrize("path", [*HELD, *RECORDS], ids=["the_runners_test", "the_older_page", *("record%d" % n for n in range(1, len(RECORDS) + 1))])
def test_e2_the_held_files_are_held(path):
    """The runner's published test, the older page on Linux readiness and the identity record of each earlier outside test file keep
    their bytes. Other bytes are refused, and so is a step that changes one of them or calls it new."""
    record = profile.authority()
    files = {name: profile._verified(name) for name in profile.BASE_FILES}
    changed, new = record["changedFiles"], record["newFiles"]
    assert profile.check_base_files(files, changed, new) is None
    _raises(E2_BYTES, lambda: profile.check_base_files(dict(files, **{path: files[path] + b"\n"}), changed, new))
    _raises(E2_NAMED, lambda: profile.check_base_files(files, dict(changed, **{path: {"afterSha256": "0" * 64}}), new))
    _raises(E2_NAMED, lambda: profile.check_base_files(files, changed, dict(new, **{path: _sha(files[path])})))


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
    """A hunk that changes a named line, with its before-text taken away, only adds a line there: its span is empty, and the
    file names none like it. The product repositories' plans do name one."""
    classes, changed, befores = _errata_inputs()
    changed = json.loads(json.dumps(changed))
    position = classes[NAMED].index("other")
    assert changed[NAMED]["reverseHunks"][position]["insertBase64"]
    changed[NAMED]["reverseHunks"][position]["insertBase64"] = ""
    _raises(E3_LINES + "%s hunk %d" % (NAMED, position), lambda: profile.check_errata(classes, changed, befores))
    for name in PRODUCTS:
        assert SPANS[PLAN[name]] == ((PLACE[name], PLACE[name] - 1),)
        assert [hunk["insertBase64"] for hunk in changed[PLAN[name]]["reverseHunks"]] == [""]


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


def _hunk_inputs():
    record = profile.authority()
    raw = profile.reviewed_bytes(profile.HUNK_RECORD_PATH)
    afters = {path: profile.reviewed_bytes(path) for path, entry in record["changedFiles"].items() if "reverseHunks" in entry}
    rule = profile._era_rule(profile.READER_PATH, profile.READER_NAME)
    assert rule.RULE_V26_SHA256 == profile.HUNK_RULE_SHA256 and rule.classify is rule.classify_v26   # [R4-OQ1]
    context = profile._v24_context(record, json.loads(raw)["hunkClassContext"])
    assert context == rule.context_v24(record, json.loads(raw)["hunkClassContext"])
    assert context["products"] == list(PRODUCTS) and context["steps"] == [1, 4] and context["pairs"] == [[367, 371]]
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
    "context_packet": (V6_CONTEXT, _changed_context(newPacket="MET-PERF-054")),
    "context_validator": (V6_CONTEXT, _changed_context(prevValidator="scripts/validate_met_perf_053.py")),
    "context_test": (V6_CONTEXT, _changed_context(prevTest="tests/test_met_perf_053.py")),
    "count_pairs": (V6_CONTEXT, _changed_context(countPairs=[[313, 315]])),
    "steps": (V6_CONTEXT, _changed_context(steps=[1, 9])),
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


@pytest.mark.parametrize("steps", ["[1, 4]", "[true, 4]", "[1, true]", "[1.0, 4]", "[1, 4.0]"])
def test_v6_both_steps_are_integers_by_type(steps):
    """#303: all but [1, true] equal [1, 4] in Python. Written the same way, the integers pass."""
    raw, changed, afters, classify, context = _hunk_inputs()
    record, value = json.loads(raw), json.loads(steps)
    assert (record["hunkClassContext"]["steps"] == value) is (steps != "[1, true]")
    record["hunkClassContext"]["steps"] = value
    written = (json.dumps(record, indent=1, ensure_ascii=False) + "\n").encode("utf-8")
    check = lambda: profile.check_hunk_record(written, changed, afters, classify, context, profile.HUNK_RULE_SHA256)
    if steps == "[1, 4]":
        assert check() is None
    else:
        _raises(V6_CONTEXT, check)


def test_v6_the_readers_digest_line_stands_once(monkeypatch):
    """The reader's own digest line written twice: its rule answers as before, and only the count of that line refuses."""
    assert profile.validate_hunk_record() is None
    verified, line = profile._verified, b'\nRULE_V26_SHA256 = "' + profile.HUNK_RULE_SHA256.encode("ascii") + b'"\n'
    assert verified(READER).count(line.strip()) == 1
    monkeypatch.setattr(profile, "_verified", lambda path: verified(path) + (line if path == READER else b""))
    _raises(V6_PINNED, profile.validate_hunk_record)


# the refusals of authority() and validate() themselves, each with its message --------------------------------------


def _changed_member(name, **members):
    return lambda record: record[name].update(members)


ACCEPTED_BASE = "accepted 367-packet base"
AUTHORITY_CHANGES = {
    "member": ("closed checkpoint off history authority", lambda record: record.update(extra=1)),
    "schema": (ACCEPTED_BASE, lambda record: record.update(schemaVersion="x")),
    "packet": (ACCEPTED_BASE, lambda record: record.update(authorityPacket="MET-PERF-054")),
    "base": (ACCEPTED_BASE, lambda record: record.update(acceptedBase="0" * 40)),
    "baseline_short": (ACCEPTED_BASE, lambda record: record["baselinePackets"].pop("MET-001")),
    "own_packet_in_the_baseline": (ACCEPTED_BASE, lambda record: record["baselinePackets"].update(
        {"MET-PERF-055": record["baselinePackets"].pop("MET-001")})),
    "packet_digest": (ACCEPTED_BASE, lambda record: record.update(packetSha256="0" * 63)),
    "product_dropped": ("product packets", lambda record: record["productPackets"].pop(LAST)),
    "product_order": ("product packets", lambda record: record["productPackets"].update(
        {FIRST: record["productPackets"].pop(FIRST)})),
    "product_digest": ("product packets", _changed_member("productPackets", **{FIRST: "0" * 63})),
    "comparator_digest": ("product comparators", lambda record: record["productComparators"][FIRST].update(
        sha256="0" * 64)),
    "comparator_order": ("product comparators", lambda record: record["productComparators"].update(
        {FIRST: record["productComparators"].pop(FIRST)})),
    "baseline_name": ("predecessor packet identity", lambda record: record["baselinePackets"].update(
        {"met-001": record["baselinePackets"].pop("MET-001")})),
    "new_digest": ("new source digest", _changed_member("newFiles", **{OWN_TEST: "0" * 63})),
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


FORMS = {     # one change of the packet's form for each clause of validate()'s own test
    "form_id": {"id": "MET-PERF-055A"},
    "form_repository": {"repository": "mas-harness-operator"},
    "form_predecessors": {"predecessors": ["MET-PERF-054", "MET-PERF-053"]},
    "form_warm_source": {"warmSourceAccess": "ALLOWED"},
    "form_source_reuse": {"sourceReuse": ["x"]},
    "form_prefetch": {"prefetchCommands": [["make", "prefetch"]]},
    "form_execution": {"offlineExecution": {}},
    "form_live_campaign": {"liveCampaignExecution": None},
}


@pytest.mark.parametrize("change", ["catalog", "validator", "packet_yaml", *FORMS, "commands", "path_omitted", "path_unreviewed", "changed_file",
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
        message = "closed 383-packet catalog retaining the 371-packet checkpoint"
    elif change == "validator":
        record["validatorNormalizedSha256"] = "0" * 64
        message = "checkpoint off validator drift"
    elif change == "packet_yaml":
        record["packetSha256"] = "0" * 64
        message = "packet YAML drift: MET-PERF-055"
    elif change in ("commands", *FORMS):
        own_raw = profile.reviewed_bytes(OWN_PATH)
        own = _load_once(own_raw)
        given = (dict(own, **FORMS[change]) if change in FORMS
                 else dict(own, offlineAcceptanceCommands=own["offlineAcceptanceCommands"][:-1]))
        monkeypatch.setattr(profile, "safe_load", lambda raw: given if raw == own_raw else _load_once(raw))
        monkeypatch.setattr(profile, "validate_packet_payloads", lambda packets: None)
        message = "closed source-only checkpoint-off packet" if change in FORMS else COMMANDS_MESSAGE
    elif change == "path_omitted":
        record["newFiles"]["tests/other.py"] = "0" * 64
        message = "unreviewed or omitted checkpoint-off packet path"
    elif change == "path_unreviewed":
        record["newFiles"].pop(OWN_TEST)
        message = "unreviewed or omitted checkpoint-off packet path"
    elif change == "changed_file":
        record["changedFiles"][NAMED]["afterSha256"] = "0" * 64
        message = "unreviewed current source: " + NAMED
    elif change == "layer_check":
        monkeypatch.setattr(profile, "ERA_SHA256", {})
        message = V1_BOUND
    else:
        record["newFiles"][OWN_TEST] = "0" * 64
        message = "new source drift: " + OWN_TEST
    _raises(message, profile.validate)


def test_validate_holds_a_changed_files_older_digest(monkeypatch):
    """The second half of validate()'s line on a changed file: its bytes are the reviewed ones, and only the digest that the
    authority names for the bytes before the step is another one."""
    record = deepcopy(profile.authority())
    monkeypatch.setattr(profile, "safe_load", _load_once)
    monkeypatch.setattr(profile, "authority", lambda: record)
    assert _sha(profile.reviewed_bytes(NAMED)) == record["changedFiles"][NAMED]["afterSha256"]
    record["changedFiles"][NAMED]["beforeSha256"] = "0" * 64
    _raises("unreviewed current source: " + NAMED, profile.validate)


# the calls, and the refusals of the inherited part that no case above reaches ----------------------------------------

# in the layer's order; after them the canonical hunks of each changed file
CALLED = ("check_packet_files", "check_older_bytes", "check_release_condition", *("check_product_bytes", "check_product_facts") * len(PRODUCTS),
          *("check_key_order",) * len(PRODUCTS), "check_own_paths", *("check_plan",) * len(PRODUCTS), "check_own_plan_item",
          "check_named_exception", "check_registry", "check_closer_position", "check_pairs",
          "check_one_per_repository", "check_branch_unique", "check_comparators",
          *("check_inheritance",) * len(PRODUCTS), "check_rule_records", "check_base_files", "check_errata", "check_hunk_record")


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
    """Each check is a recorder here, so a call that is taken out of validate_met_perf_055, or out of a part that it calls, is
    a gap in the list; so is an era file that is not read first. validate() calls the one of the commands;
    P5's two counts are fed by this file alone."""
    seen, read, names = _recorded(monkeypatch)
    assert tuple(name for name, _given in seen) == CALLED + ("check_canonical_hunks",) * len(profile._PROJECTION_RULES)
    assert read[:len(profile.ERA_SHA256)] == list(profile.ERA_SHA256)
    assert set(names) == {name for name, _given in seen} | {"check_ownership", "check_dispatch", "check_commands"}


def test_the_layers_checks_are_handed_what_was_read(monkeypatch):
    """A check that is called with an empty value, or with another file's bytes, would refuse nothing: each one is handed
    the live bytes, or the live packets, of exactly its own subject."""
    live, record = profile.reviewed_bytes, profile.authority()
    seen, _read, _names = _recorded(monkeypatch)
    given = {}
    for name, values in seen:
        given.setdefault(name, []).append(values)
    files = lambda paths: {path: live(path) for path in paths}
    expected = {
        "check_packet_files": [(files(profile.PACKET_FILES),)], "check_older_bytes": [(_older(),)],
        "check_release_condition": [(live(profile.CONDITION_PATH), live(profile.READINESS_PATH))],
        "check_closer_position": [(live(profile.CHAIN_PATH),)], "check_pairs": [(_listed(),)],
        "check_registry": [(live(profile.REGISTRY_PATH), files((profile.PACKET_BRIEF,)))],
        "check_base_files": [(files(profile.BASE_FILES), record["changedFiles"], record["newFiles"])],
    }
    packets, yaml = _chain_packets(), lambda name: "task-packets/" + name + ".yaml"
    expected.update({
        "check_product_bytes": [(name, live(yaml(name))) for name in PRODUCTS],
        "check_product_facts": [(name, packets[name]) for name in PRODUCTS],
        "check_key_order": [(packets[name], packets[COMPARATOR[name]]) for name in PRODUCTS],
        "check_named_exception": [(packets["MET-PERF-055"],)],
        "check_own_paths": [(packets["MET-PERF-055"],)], "check_plan": [(path, live(path)) for path in PLAN.values()],
        "check_own_plan_item": [(live(PLAN00),)],
        "check_one_per_repository": [(packets,)], "check_branch_unique": [(packets,)],
        "check_comparators": [(record["productComparators"],)],
        "check_inheritance": [(name, packets[name], packets[COMPARATOR[name]]) for name in PRODUCTS],
        "check_rule_records": [(live(profile.V2_RULE_PATH), files((BASE_TIE, CHAIN_RECORD, CHAIN_RULE)))],
    })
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


# two inputs that check_errata alone lets pass: the route's rules, the inverse and V6 refuse them (slot 319's content review, C10-F1) ------

E3_PATH, E3_BEFORE, E3_AFTER = "tests/made_up.py", b"one\ntwo\nthree\n", b"one\nsecond\nthree\nfour\n"
E3_PLACES = {     # which hunk moves, and its place: its own less the before bytes, or far behind the end
    "a_negative_place": (0, 4 - len(E3_BEFORE)),
    "a_place_behind_the_file": (1, 1_000_000_000 + len(b"second") - len(b"two")),
}


def _made_up_route(monkeypatch, hunks):
    monkeypatch.setattr(profile, "ERRATA_LINES", {E3_PATH: ((2, 2), (4, 3))})
    changed = {E3_PATH: {"beforeSha256": _sha(E3_BEFORE), "afterSha256": _sha(E3_AFTER), "reverseHunks": hunks}}
    monkeypatch.setattr(profile, "authority", lambda: {"changedFiles": changed})
    plain = tuple((hunk["at"], _b64.b64decode(hunk["removeBase64"]), _b64.b64decode(hunk["insertBase64"])) for hunk in hunks)
    return changed, plain


@pytest.mark.parametrize("case", ["true_places", *E3_PLACES])
def test_e3_a_place_outside_the_file_is_refused_by_the_route(monkeypatch, case):
    hunks = [_hunk(4, b"second", b"two"), _hunk(17, b"four\n", b"")]
    if case in E3_PLACES:
        position, at = E3_PLACES[case]
        hunks[position]["at"] = at
    changed, plain = _made_up_route(monkeypatch, hunks)
    assert profile.check_errata({E3_PATH: ["other", "other"]}, changed, {E3_PATH: E3_BEFORE}) is None
    if case == "true_places":
        assert profile._rules()[E3_PATH]["reverseHunks"] == plain and profile._inverse(E3_AFTER, plain) == E3_BEFORE
        return
    _raises("ordered inverse hunk", profile._rules)
    _raises("inverse hunk bounds", lambda: profile._inverse(E3_AFTER, plain))


def test_e3_a_hunk_without_a_class_is_refused_by_v6():
    classes, changed, befores = _errata_inputs()
    raw, _, afters, classify, context = _hunk_inputs()
    more = [*changed[NAMED]["reverseHunks"], _hunk(len(afters[NAMED]), b"", b"\n")]
    changed = dict(changed, **{NAMED: dict(changed[NAMED], reverseHunks=more)})
    assert profile.check_errata(classes, changed, befores) is None
    _raises(V6_COVER, lambda: profile.check_hunk_record(raw, changed, afters, classify, context, profile.HUNK_RULE_SHA256))
