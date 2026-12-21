from __future__ import annotations

import hashlib
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.component import Component, ComponentStatus
from app.models.evidence import EvidenceRecord
from app.models.supplier import Supplier, SupplierStatus
from app.models.supplier_component import SupplierComponent, SupplierComponentStatus
from app.schemas.sbom import (
    EvidenceFileItem,
    EvidenceVerificationResult,
    IngestedComponentSummary,
    SBOMIngestResponse,
)
from app.services import evidence_service
from app.services.exceptions import InvalidResourceInput

logger = logging.getLogger(__name__)

# Evidence directory relative to project root
EVIDENCE_DIR = Path(__file__).resolve().parent.parent.parent.parent / "evidence" / "sboms"


def ensure_evidence_dir() -> Path:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    return EVIDENCE_DIR


def detect_sbom_format(content: dict[str, Any]) -> tuple[str, str | None]:
    """Identify if the JSON is CycloneDX, SPDX, or unsupported."""
    if "bomFormat" in content and content.get("bomFormat", "").lower() == "cyclonedx":
        return "CycloneDX", str(content.get("specVersion", "1.5"))

    if "spdxVersion" in content:
        return "SPDX", str(content.get("spdxVersion", "2.3"))

    # Heuristic checks for partial specs
    if "components" in content and isinstance(content["components"], list):
        return "CycloneDX", "unknown"

    if "packages" in content and isinstance(content["packages"], list):
        return "SPDX", "unknown"

    if isinstance(content.get("dependencies"), dict) or isinstance(content.get("devDependencies"), dict):
        return "NPM_PACKAGE_JSON", str(content.get("version", "1.0.0"))

    raise InvalidResourceInput(
        "Unsupported manifest format. Upload CycloneDX JSON, SPDX JSON, package.json, or requirements.txt."
    )


def _normalize_supplier_name(raw_name: Any) -> str | None:
    if isinstance(raw_name, str):
        cleaned = raw_name.strip()
        return cleaned or None
    return None


def _extract_creator_organization(creator_entries: Any) -> str | None:
    if not isinstance(creator_entries, list):
        return None

    for creator in creator_entries:
        if not isinstance(creator, str):
            continue
        if creator.startswith("Organization:"):
            return creator.split(":", 1)[1].strip() or None
    return None


def extract_cyclonedx_data(content: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Extract supplier info and components from a CycloneDX document."""
    metadata = content.get("metadata", {})
    if not isinstance(metadata, dict):
        metadata = {}
    supplier_info = metadata.get("supplier") or metadata.get("manufacturer") or metadata.get("manufacture") or {}
    if not isinstance(supplier_info, dict):
        supplier_info = {}

    supplier_name = _normalize_supplier_name(supplier_info.get("name"))
    if not supplier_name:
        root_comp = metadata.get("component", {})
        if isinstance(root_comp, dict):
            supplier_name = _normalize_supplier_name(root_comp.get("manufacturer")) or _normalize_supplier_name(root_comp.get("name"))
        if not supplier_name:
            supplier_name = "External CycloneDX Vendor"

    supplier_code = "SUP-" + "".join(c.upper() for c in supplier_name if c.isalnum())[:12]
    if len(supplier_code) < 5:
        supplier_code = f"SUP-CDX-{abs(hash(supplier_name)) % 10000:04d}"

    supplier_data = {
        "supplier_code": supplier_code,
        "legal_name": supplier_name,
        "website": supplier_info.get("url") or None,
        "contact_email": None,
    }
    if "contact" in supplier_info and isinstance(supplier_info["contact"], list) and supplier_info["contact"]:
        contact = supplier_info["contact"][0]
        if isinstance(contact, dict):
            supplier_data["contact_email"] = contact.get("email")

    raw_components = content.get("components", [])
    extracted_components: list[dict[str, Any]] = []

    for comp in raw_components:
        if not isinstance(comp, dict):
            continue

        name = comp.get("name")
        if not name:
            continue

        c_type = comp.get("type", "library")
        if c_type in ("library", "framework"):
            norm_type = "software_library"
        elif c_type in ("operating-system", "platform"):
            norm_type = "operating_system"
        elif c_type in ("firmware", "device"):
            norm_type = "firmware_binary"
        elif c_type == "application":
            norm_type = "software_application"
        else:
            norm_type = str(c_type)

        manufacturer = comp.get("group") or comp.get("publisher") or supplier_name
        version = comp.get("version")
        part_number = comp.get("purl")
        hashes = comp.get("hashes")
        if not part_number and isinstance(hashes, list) and hashes:
            first_hash = hashes[0]
            if isinstance(first_hash, dict):
                content_value = first_hash.get("content")
                if isinstance(content_value, str):
                    part_number = content_value[:16]

        extracted_components.append({
            "component_name": name,
            "component_type": norm_type,
            "manufacturer": manufacturer[:255] if manufacturer else None,
            "part_number": part_number[:100] if isinstance(part_number, str) else None,
            "version": version[:50] if isinstance(version, str) else None,
            "description": comp.get("description"),
        })

    return supplier_data, extracted_components


def extract_spdx_data(content: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Extract supplier info and packages from an SPDX document."""
    doc_name = content.get("name", "SPDX-Software-Package")
    creation_info = content.get("creationInfo", {}) if isinstance(content.get("creationInfo"), dict) else {}
    creator_entries = creation_info.get("creators") if isinstance(creation_info.get("creators"), list) else []
    supplier_name = (
        _normalize_supplier_name(creation_info.get("creatorComment"))
        or _normalize_supplier_name(content.get("creatorComment"))
        or _extract_creator_organization(creator_entries)
        or doc_name
    )

    supplier_code = "SUP-" + "".join(c.upper() for c in doc_name if c.isalnum())[:12]
    if len(supplier_code) < 5:
        supplier_code = f"SUP-SPDX-{abs(hash(doc_name)) % 10000:04d}"

    supplier_data = {
        "supplier_code": supplier_code,
        "legal_name": supplier_name,
        "website": None,
        "contact_email": None,
    }

    raw_packages = content.get("packages", [])
    extracted_components: list[dict[str, Any]] = []

    for pkg in raw_packages:
        if not isinstance(pkg, dict):
            continue

        name = pkg.get("name")
        if not name:
            continue

        supplier_raw = pkg.get("supplier") or pkg.get("originator") or ""
        clean_manufacturer = supplier_raw.replace("Organization:", "").replace("Person:", "").strip() or supplier_name

        version = pkg.get("versionInfo")
        checksums = pkg.get("checksums", [])
        part_number = None
        if isinstance(checksums, list) and checksums:
            checksum = checksums[0]
            if isinstance(checksum, dict):
                part_number = checksum.get("checksumValue", "")[:24]
        if not part_number and isinstance(pkg.get("packageFileName"), str):
            part_number = pkg.get("packageFileName")[:32]

        extracted_components.append({
            "component_name": name,
            "component_type": "software_library",
            "manufacturer": clean_manufacturer[:255] if clean_manufacturer else None,
            "part_number": part_number[:100] if isinstance(part_number, str) else None,
            "version": version[:50] if isinstance(version, str) else None,
            "description": pkg.get("description") or pkg.get("summary"),
        })

    return supplier_data, extracted_components


def extract_package_json_data(content: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Extract direct code dependencies from a Node.js package.json manifest."""
    proj_name = _normalize_supplier_name(content.get("name")) or "NodeJS-Application"
    author_raw = content.get("author")
    author_name = (
        _normalize_supplier_name(author_raw.get("name"))
        if isinstance(author_raw, dict)
        else _normalize_supplier_name(author_raw)
    )
    supplier_name = author_name or f"{proj_name} (NPM Ecosystem)"
    supplier_code = "SUP-NPM-" + "".join(c.upper() for c in proj_name if c.isalnum())[:10]

    supplier_data = {
        "supplier_code": supplier_code,
        "legal_name": supplier_name,
        "website": content.get("homepage") if isinstance(content.get("homepage"), str) else None,
        "contact_email": None,
    }

    combined: dict[str, Any] = {}
    if isinstance(content.get("dependencies"), dict):
        combined.update(content["dependencies"])
    if isinstance(content.get("devDependencies"), dict):
        combined.update(content["devDependencies"])

    extracted_components: list[dict[str, Any]] = []
    for pkg_name, raw_ver in combined.items():
        clean_ver = re.sub(r"^[^0-9]*", "", str(raw_ver or "")).strip() or None
        extracted_components.append({
            "component_name": str(pkg_name).strip(),
            "component_type": "software_library",
            "manufacturer": "NPM Registry",
            "part_number": f"npm:{pkg_name}"[:100],
            "version": clean_ver[:50] if clean_ver else None,
            "description": f"Direct Node.js dependency from {proj_name} package.json",
        })

    return supplier_data, extracted_components


def extract_requirements_txt_data(raw_text: str, filename: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Extract pinned/constrained Python dependencies from a requirements.txt manifest."""
    stem = Path(filename).stem or "python-app"
    supplier_code = "SUP-PYPI-" + "".join(c.upper() for c in stem if c.isalnum())[:10]
    supplier_data = {
        "supplier_code": supplier_code,
        "legal_name": f"PyPI Dependencies ({stem})",
        "website": "https://pypi.org",
        "contact_email": None,
    }

    extracted_components: list[dict[str, Any]] = []
    req_pattern = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=|>|<)?\s*([0-9][A-Za-z0-9_.\-]*)?")

    for raw_line in raw_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = req_pattern.match(line)
        if not match:
            continue
        pkg_name = match.group(1)
        version = match.group(2)
        extracted_components.append({
            "component_name": pkg_name,
            "component_type": "software_library",
            "manufacturer": "PyPI Ecosystem",
            "part_number": f"pypi:{pkg_name.lower()}"[:100],
            "version": version[:50] if version else None,
            "description": f"Direct Python dependency parsed from {filename}",
        })

    if not extracted_components:
        raise InvalidResourceInput("No valid Python dependencies found in requirements.txt.")

    return supplier_data, extracted_components


def ingest_sbom(
    db: Session,
    raw_bytes: bytes,
    filename: str,
) -> SBOMIngestResponse:
    """Parse, cryptographically hash, and store SBOM or code dependency manifest into database and vault."""
    # 1. Compute SHA-256 for cryptographic evidence
    sha256_hash = hashlib.sha256(raw_bytes).hexdigest()

    # 2. Persist raw artifact to evidence vault
    evidence_dir = ensure_evidence_dir()
    safe_filename = f"{sha256_hash[:12]}_{Path(filename).name}"
    evidence_file_path = evidence_dir / safe_filename
    evidence_file_path.write_bytes(raw_bytes)

    # 3. Parse Python requirements.txt OR JSON (CycloneDX, SPDX, package.json)
    if filename.lower().endswith(".txt"):
        try:
            raw_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidResourceInput(f"Invalid UTF-8 text file: {exc}") from exc
        format_name, spec_version = "PYTHON_REQUIREMENTS", "PEP-508"
        supplier_data, components_data = extract_requirements_txt_data(raw_text, filename)
    else:
        try:
            content = json.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:
            raise InvalidResourceInput(f"Invalid JSON file: {exc}") from exc

        format_name, spec_version = detect_sbom_format(content)

        if format_name == "CycloneDX":
            supplier_data, components_data = extract_cyclonedx_data(content)
        elif format_name == "SPDX":
            supplier_data, components_data = extract_spdx_data(content)
        else:
            supplier_data, components_data = extract_package_json_data(content)

    # 4. Resolve or create Supplier
    supplier = db.scalar(
        select(Supplier).where(
            (Supplier.supplier_code == supplier_data["supplier_code"])
            | (Supplier.legal_name == supplier_data["legal_name"])
        )
    )
    if not supplier:
        supplier = Supplier(
            supplier_code=supplier_data["supplier_code"],
            legal_name=supplier_data["legal_name"],
            website=supplier_data.get("website"),
            contact_email=supplier_data.get("contact_email"),
            status=SupplierStatus.ACTIVE,
        )
        db.add(supplier)
        db.flush()

    # 5. Process Components & Associations
    components_created = 0
    components_existing = 0
    associations_created = 0
    summaries: list[IngestedComponentSummary] = []

    for c_data in components_data:
        # Check if component already exists
        comp: Component | None = None
        if c_data.get("manufacturer") and c_data.get("part_number"):
            comp = db.scalar(
                select(Component).where(
                    Component.manufacturer == c_data["manufacturer"],
                    Component.part_number == c_data["part_number"],
                )
            )

        if not comp:
            comp = db.scalar(
                select(Component).where(
                    Component.component_name == c_data["component_name"],
                    Component.version == c_data["version"],
                )
            )

        is_new = False
        if not comp:
            comp = Component(
                component_name=c_data["component_name"],
                component_type=c_data["component_type"],
                manufacturer=c_data.get("manufacturer"),
                part_number=c_data.get("part_number"),
                version=c_data.get("version"),
                description=c_data.get("description"),
                status=ComponentStatus.ACTIVE,
            )
            db.add(comp)
            db.flush()
            components_created += 1
            is_new = True
        else:
            components_existing += 1

        # Check association with supplier
        assoc = db.scalar(
            select(SupplierComponent).where(
                SupplierComponent.supplier_id == supplier.id,
                SupplierComponent.component_id == comp.id,
            )
        )
        if not assoc:
            assoc = SupplierComponent(
                supplier_id=supplier.id,
                component_id=comp.id,
                supplier_part_number=c_data.get("part_number"),
                status=SupplierComponentStatus.ACTIVE,
            )
            db.add(assoc)
            associations_created += 1

        summaries.append(
            IngestedComponentSummary(
                id=comp.id,
                component_name=comp.component_name,
                component_type=comp.component_type,
                manufacturer=comp.manufacturer,
                part_number=comp.part_number,
                version=comp.version,
                status=comp.status.value,
                is_new=is_new,
            )
        )

    db.commit()

    # 6. Register cryptographic evidence artifact in PostgreSQL Evidence Vault (idempotent per supplier + SHA-256)
    existing_evidence = db.scalar(
        select(EvidenceRecord).where(
            EvidenceRecord.supplier_id == supplier.id,
            EvidenceRecord.sha256_checksum == sha256_hash,
        )
    )
    if not existing_evidence:
        evidence_service.register_evidence(
            db=db,
            title=f"{format_name} {spec_version} - {Path(filename).name}",
            file_path=str(evidence_file_path),
            evidence_type=f"SBOM_{format_name.upper()}",
            supplier_id=supplier.id,
            submitted_by="sbom_ingestion",
            validity_days_ttl=90,
        )

    return SBOMIngestResponse(
        filename=filename,
        sha256_checksum=sha256_hash,
        format_detected=format_name,
        spec_version=spec_version,
        supplier_id=supplier.id,
        supplier_code=supplier.supplier_code,
        supplier_name=supplier.legal_name,
        total_components_detected=len(components_data),
        components_created=components_created,
        components_existing=components_existing,
        associations_created=associations_created,
        evidence_path=str(evidence_file_path),
        ingested_components=summaries,
        ingested_at=datetime.now(timezone.utc),
    )


def find_matching_evidence_file(hash_value: str) -> Path | None:
    """Return the stored evidence artifact that matches a SHA-256 hash value."""
    evidence_dir = ensure_evidence_dir()
    target_prefix = f"{hash_value[:12]}_"
    for file_path in evidence_dir.iterdir():
        if file_path.is_file() and file_path.name.startswith(target_prefix):
            return file_path
    return None


def verify_evidence_file(raw_bytes: bytes, filename: str) -> EvidenceVerificationResult:
    """Verify that a file matches a previously archived cryptographic evidence artifact."""
    sha256_hash = hashlib.sha256(raw_bytes).hexdigest()
    evidence_path = find_matching_evidence_file(sha256_hash)
    verified = evidence_path is not None
    status = "VERIFIED" if verified else "MISMATCHED_OR_NOT_FOUND"

    return EvidenceVerificationResult(
        filename=Path(filename).name,
        sha256_checksum=sha256_hash,
        evidence_file=str(evidence_path) if evidence_path else None,
        file_size_bytes=len(raw_bytes),
        is_verified=verified,
        verification_status=status,
    )


def list_evidence_vault() -> list[EvidenceFileItem]:
    """Retrieve all cryptographically stored evidence artifacts."""
    evidence_dir = ensure_evidence_dir()
    items: list[EvidenceFileItem] = []

    for file_path in evidence_dir.glob("*_*"):
        if file_path.is_file():
            stat = file_path.stat()
            file_bytes = file_path.read_bytes()
            sha256 = hashlib.sha256(file_bytes).hexdigest()
            items.append(
                EvidenceFileItem(
                    filename=file_path.name,
                    sha256_checksum=sha256,
                    file_size_bytes=stat.st_size,
                    stored_at=datetime.fromtimestamp(stat.st_ctime, tz=timezone.utc),
                )
            )

    return sorted(items, key=lambda x: x.stored_at, reverse=True)
