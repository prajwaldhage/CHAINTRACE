import json
import unittest

from backend.inventory import parse_manifest


class ChainMapRoots(unittest.TestCase):
    def test_inventory_is_not_a_project_edge(self):
        scan = parse_manifest("requirements.txt", "Flask==2.2.5\nJinja2==3.1.2")
        self.assertNotIn("projectDependencies", scan)
        self.assertFalse(any(row["dependsOn"] for row in scan["bom"]["dependencies"]))

    def test_declared_runtime_dependency(self):
        scan = parse_manifest("pyproject.toml", '[project]\ndependencies=["Flask==2.2.5"]')
        self.assertEqual(scan["projectDependencies"], ["pkg:pypi/flask@2.2.5"])

    def test_lockfile_requires_explicit_project(self):
        lock = """
        [[package]]
        name = "store"
        version = "1"
        dependencies = [{name = "client"}]
        [[package]]
        name = "client"
        version = "2"
        dependencies = [{name = "shared"}]
        [[package]]
        name = "shared"
        version = "3"
        """
        self.assertNotIn("projectDependencies", parse_manifest("uv.lock", lock))
        local = lock.replace('name = "store"', 'name = "store"\nsource = {editable = "."}')
        scan = parse_manifest("uv.lock", local)
        self.assertEqual(scan["projectDependencies"], ["pkg:pypi/client@2"])

    def test_sbom_version_and_ecosystem(self):
        bom = {
            "bomFormat": "CycloneDX",
            "metadata": {"component": {"bom-ref": "app"}},
            "components": [
                {"bom-ref": ref, "name": "lib", "version": version,
                 "purl": f"pkg:{ecosystem}/lib@{version}"}
                for ref, ecosystem, version in [
                    ("a", "pypi", "1"), ("b", "pypi", "2"), ("c", "npm", "1")
                ]
            ],
            "dependencies": [{"ref": "app", "dependsOn": ["b", "c", "missing"]}],
        }
        scan = parse_manifest("bom.json", json.dumps(bom))
        self.assertEqual(scan["projectDependencies"], ["pkg:pypi/lib@2"])

