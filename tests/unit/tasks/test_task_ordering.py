from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.tasks import (
    UNASSESSED_PACKAGE_SEVERITY,
    LayerPackageVersion,
    LayerRemediationTask,
    PackageRemediationTask,
    get_ordered_patch_tasks,
    get_package_severity,
)


def make_package_task(name: str, *severities: str) -> PackageRemediationTask:
    records = {
        f"CVE-{index}": RemediationRecord(
            vulnerability_id=f"CVE-{index}",
            recipe=name,
            layer="meta-product",
            current_version="1.0",
            first_fixed_version="",
            summary="Finding",
            affected_sources=[],
            recommendation_rationale="",
            threat_model_context="",
            strategy="custom_patch",
            severity=severity,
        )
        for index, severity in enumerate(severities)
    }
    return PackageRemediationTask(
        name=name,
        layer="meta-product",
        current_version="1.0",
        records=records,
    )


def make_layer_task(name: str, *recipes: str) -> LayerRemediationTask:
    packages = [
        LayerPackageVersion(
            recipe=recipe,
            current_version="1.0",
            first_fixed_versions={},
        )
        for recipe in recipes
    ]
    return LayerRemediationTask(name=name, packages=packages)


def test_get_package_severity_uses_most_severe_record() -> None:
    task = make_package_task("recipe", "LOW", "CRITICAL")

    assert get_package_severity(task) == 0
    assert get_package_severity(make_package_task("empty")) == (
        UNASSESSED_PACKAGE_SEVERITY
    )
    assert get_package_severity(make_package_task("unknown", "unknown")) == (
        UNASSESSED_PACKAGE_SEVERITY
    )


def test_patch_tasks_are_ordered_by_severity_with_layers_first() -> None:
    critical_package = make_package_task("z-critical", "CRITICAL")
    low_package = make_package_task("a-low", "LOW")
    package_tasks = [low_package, critical_package]
    unknown_layer = make_layer_task("layer-unknown")
    low_layer = make_layer_task("layer-low", "a-low")
    low_layer.package_tasks = [make_package_task("a-low", "HIGH")]
    critical_layer = make_layer_task("layer-critical", "z-critical")
    critical_layer.package_tasks = [critical_package]

    ordered = get_ordered_patch_tasks(
        package_tasks,
        [unknown_layer, low_layer, critical_layer],
    )

    assert ordered == [
        critical_layer,
        low_layer,
        unknown_layer,
        critical_package,
        low_package,
    ]
