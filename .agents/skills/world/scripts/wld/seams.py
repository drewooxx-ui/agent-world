"""Zero-dependency JSON Schema validator + Provider->Consumer Seam Compatibility checker."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

from .core import diag, load_json


def _type_matches(value: Any, expected: Any) -> bool:
    if isinstance(expected, list):
        return any(_type_matches(value, t) for t in expected)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    return True


def validate_instance(instance: Any, schema: Dict[str, Any], path: str = "$") -> List[str]:
    """Validate a JSON instance against a JSON Schema subset (Draft 2020-12 core keywords)."""
    errs: List[str] = []
    if "const" in schema and instance != schema["const"]:
        errs.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")
    if "enum" in schema and instance not in schema["enum"]:
        errs.append(f"{path}: value {instance!r} not in enum {schema['enum']!r}")
    if "type" in schema and not _type_matches(instance, schema["type"]):
        errs.append(f"{path}: expected type {schema['type']!r}, got {type(instance).__name__}")
        return errs

    if isinstance(instance, dict):
        for req in schema.get("required", []):
            if req not in instance:
                errs.append(f"{path}: missing required key '{req}'")
        props = schema.get("properties", {})
        for k, v in instance.items():
            if k in props:
                errs.extend(validate_instance(v, props[k], f"{path}.{k}"))
            elif schema.get("additionalProperties") is False:
                errs.append(f"{path}: unexpected additional property '{k}'")
    elif isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errs.append(f"{path}: array len {len(instance)} < minItems {schema['minItems']}")
        if "items" in schema and isinstance(schema["items"], dict):
            for idx, item in enumerate(instance):
                errs.extend(validate_instance(item, schema["items"], f"{path}[{idx}]"))
    elif isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errs.append(f"{path}: string len {len(instance)} < minLength {schema['minLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errs.append(f"{path}: string {instance!r} failed pattern {schema['pattern']!r}")
    elif isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errs.append(f"{path}: value {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errs.append(f"{path}: value {instance} > maximum {schema['maximum']}")

    return errs


def _types_compatible(prov_type: Any, cons_type: Any) -> bool:
    if prov_type == cons_type:
        return True
    if prov_type == "integer" and cons_type == "number":
        return True
    if isinstance(cons_type, list) and prov_type in cons_type:
        return True
    return False


def check_seam_compatibility(wid: str, worlds: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Verify:
      1. Declared input/output seam schemas exist & parse as valid JSON Schema.
      2. Explicit provider->consumer seam bindings (seams.bindings[]) are structurally type/bound compatible.
      3. Any fixtures in seams/examples/*.json validate against their matching schema.
    """
    issues: List[Dict[str, Any]] = []
    winfo = worlds[wid]
    wdir: Path = winfo["path"]
    seams = winfo["data"].get("seams", {})

    loaded_schemas: Dict[str, Dict[str, Any]] = {}
    for direction in ("inputs", "outputs"):
        for rel in seams.get(direction, []):
            sp = wdir / rel
            if not sp.exists():
                issues.append(diag(
                    "ERR_MISSING_SEAM_FILE", "ERROR", f"{wid}:seams.{direction}",
                    f"Declared seam file '{rel}' does not exist in {winfo['rel_path']}.",
                    f"Create '{rel}' as a valid JSON Schema before fanning out workers.",
                ))
                continue
            if sp.suffix == ".json":
                try:
                    sc = load_json(sp)
                    if not isinstance(sc, dict) or ("type" not in sc and "$schema" not in sc and "properties" not in sc):
                        issues.append(diag(
                            "ERR_INVALID_SEAM_SCHEMA", "ERROR", f"{wid}:{rel}",
                            f"Seam schema '{rel}' lacks valid JSON Schema structure.",
                            "Provide a valid JSON Schema object.",
                        ))
                    else:
                        loaded_schemas[rel] = sc
                except Exception as exc:
                    issues.append(diag("ERR_INVALID_SEAM_SCHEMA", "ERROR", f"{wid}:{rel}", f"Invalid JSON in '{rel}': {exc}", "Fix JSON syntax."))

    # Check explicit provider->consumer seam bindings
    for idx, binding in enumerate(seams.get("bindings", [])):
        prov_id = binding.get("provider")
        prov_out = binding.get("provider_output")
        cons_in = binding.get("consumer_input")
        field_map = binding.get("field_map", {})
        subj = f"{wid}:seams.bindings[{idx}]"

        if prov_id not in worlds:
            issues.append(diag("ERR_SEAM_UNKNOWN_PROVIDER", "ERROR", subj, f"Binding references unknown provider '{prov_id}'.", "Fix provider world_id."))
            continue
        p_path = worlds[prov_id]["path"] / str(prov_out)
        c_path = wdir / str(cons_in)
        if not p_path.exists():
            issues.append(diag("ERR_SEAM_MISSING_PROVIDER_SCHEMA", "ERROR", subj, f"Provider schema '{prov_out}' missing in '{prov_id}'.", "Create or fix provider_output path."))
            continue
        if not c_path.exists():
            issues.append(diag("ERR_SEAM_MISSING_CONSUMER_SCHEMA", "ERROR", subj, f"Consumer schema '{cons_in}' missing in '{wid}'.", "Create or fix consumer_input path."))
            continue

        p_sc = load_json(p_path)
        c_sc = load_json(c_path)
        p_props = p_sc.get("properties", {})
        c_props = c_sc.get("properties", {})
        p_req = set(p_sc.get("required", []))
        c_req = set(c_sc.get("required", []))

        for p_field, c_field in field_map.items():
            if p_field not in p_props:
                issues.append(diag(
                    "ERR_SEAM_MISSING_FIELD", "ERROR", subj,
                    f"Provider '{prov_id}' output '{prov_out}' does not declare field '{p_field}'.",
                    f"Add '{p_field}' to provider output schema or update field_map.",
                ))
                continue
            if c_field not in c_props:
                issues.append(diag(
                    "ERR_SEAM_MISSING_FIELD", "ERROR", subj,
                    f"Consumer '{wid}' input '{cons_in}' does not declare field '{c_field}'.",
                    f"Add '{c_field}' to consumer input schema or update field_map.",
                ))
                continue
            pt = p_props[p_field].get("type")
            ct = c_props[c_field].get("type")
            if pt and ct and not _types_compatible(pt, ct):
                issues.append(diag(
                    "ERR_SEAM_TYPE_INCOMPATIBLE", "ERROR", subj,
                    f"Seam type shear: '{prov_id}.{p_field}' ({pt}) is incompatible with '{wid}.{c_field}' ({ct}).",
                    "Align provider output type and consumer input type in seams/.",
                ))
            # If consumer requires the field, provider must guarantee it
            if c_field in c_req and p_field not in p_req:
                issues.append(diag(
                    "ERR_SEAM_OPTIONAL_TO_REQUIRED", "ERROR", subj,
                    f"Consumer '{wid}' requires '{c_field}', but provider '{prov_id}' leaves '{p_field}' optional.",
                    f"Mark '{p_field}' required in '{prov_out}' or make '{c_field}' optional.",
                ))
            # Numeric bound compatibility: provider minimum must satisfy consumer minimum
            p_min = p_props[p_field].get("minimum")
            c_min = c_props[c_field].get("minimum")
            if p_min is not None and c_min is not None and p_min < c_min:
                issues.append(diag(
                    "ERR_SEAM_BOUND_INCOMPATIBLE", "ERROR", subj,
                    f"Provider '{prov_id}.{p_field}' allows minimum {p_min} < consumer '{wid}.{c_field}' minimum {c_min}.",
                    "Tighten provider minimum or widen consumer minimum.",
                ))

    # Validate any fixture payloads declared under seams.fixtures[]
    for fx in seams.get("fixtures", []):
        sc_rel = fx.get("schema")
        data_rel = fx.get("data")
        expect_valid = bool(fx.get("expect_valid", True))
        sc_path = wdir / str(sc_rel)
        dt_path = wdir / str(data_rel)
        if not sc_path.exists() or not dt_path.exists():
            issues.append(diag("ERR_MISSING_FIXTURE", "ERROR", f"{wid}:seams.fixtures", f"Fixture schema or data missing ({sc_rel}, {data_rel}).", "Restore fixture files."))
            continue
        errs = validate_instance(load_json(dt_path), load_json(sc_path))
        if expect_valid and errs:
            issues.append(diag("ERR_FIXTURE_SCHEMA_FAIL", "ERROR", f"{wid}:{data_rel}", f"Fixture failed schema '{sc_rel}': {errs[0]}", "Fix fixture payload or schema."))
        elif (not expect_valid) and not errs:
            issues.append(diag("ERR_NEGATIVE_FIXTURE_PASSED", "ERROR", f"{wid}:{data_rel}", f"Invalid fixture unexpectedly passed schema '{sc_rel}'.", "Tighten seam schema."))

    return issues
