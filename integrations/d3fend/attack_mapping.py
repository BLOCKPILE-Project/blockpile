"""Finds the ATT&CK techniques that a D3FEND technique counters.

D3FEND links a defense to an attack through a digital artifact
they both touch. For example, Process Termination "terminates"
a Process, and OS Credential Dumping "accesses" a Process.
An attack is mapped when its artifact is the defense's artifact
or a narrower kind of it. This is the same inference D3FEND
uses for the ATT&CK mappings it shows on its website.
"""
import csv
import re
from pathlib import Path

import requests
from pydantic import BaseModel

# The same fixed version as the D3FEND table, so results are repeatable
ONTOLOGY_URL = (
    "https://raw.githubusercontent.com/d3fend/d3fend-ontology/"
    "1.6.0/src/ontology/d3fend-protege.ttl"
)
MAPPING_FILE = Path(__file__).parent / "d3fend-attack-1.6.0.csv"
COLUMNS = [
    "D3FEND ID", "D3FEND Relation", "D3FEND Artifact",
    "ATT&CK ID", "ATT&CK Technique", "ATT&CK Relation",
    "ATT&CK Artifact", "ATT&CK Definition",
]

# Caldera runs ATT&CK Enterprise techniques, so ICS (T0xxx)
# and other frameworks in the ontology are left out
ENTERPRISE_ID = re.compile(r"^T1\d{3}(\.\d{3})?$")


class AttackTechnique(BaseModel):
    """One ATT&CK technique that a D3FEND technique counters."""
    id: str
    name: str
    definition: str
    # Why they are linked, for example
    # "defense terminates Process, attack accesses Process"
    links: list[str]


def _build_mapping_file() -> None:
    """Download the D3FEND ontology once and save every link as CSV."""
    # Needed only here, so the rest of the project runs without it
    import rdflib
    from rdflib.namespace import OWL, RDFS

    d3f = rdflib.Namespace("http://d3fend.mitre.org/ontologies/d3fend.owl#")
    response = requests.get(ONTOLOGY_URL, timeout=60)
    response.raise_for_status()
    graph = rdflib.Graph()
    graph.parse(data=response.text, format="turtle")

    def short(uri) -> str:
        return str(uri).split("#")[-1]

    def artifact_links(technique):
        """Pairs of (relation, artifact) written on the technique."""
        for parent in graph.objects(technique, RDFS.subClassOf):
            if isinstance(parent, rdflib.BNode):
                relation = graph.value(parent, OWL.onProperty)
                artifact = graph.value(parent, OWL.someValuesFrom)
                if relation is not None and isinstance(
                    artifact, rdflib.URIRef
                ):
                    yield relation, artifact

    def broader(artifact) -> set:
        """The artifact and every artifact it is a kind of."""
        found = {artifact}
        todo = [artifact]
        while todo:
            for parent in graph.objects(todo.pop(), RDFS.subClassOf):
                if isinstance(parent, rdflib.URIRef) and parent not in found:
                    found.add(parent)
                    todo.append(parent)
        return found

    # 1. For each artifact, the attacks that touch it or a narrower kind
    attacks_by_artifact = {}
    for attack, attack_id in graph.subject_objects(d3f["attack-id"]):
        attack_id = str(attack_id).strip()
        if not ENTERPRISE_ID.match(attack_id):
            continue
        name = str(graph.value(attack, RDFS.label) or "").strip()
        definition = str(graph.value(attack, d3f.definition) or "").strip()
        for relation, artifact in artifact_links(attack):
            for kind in broader(artifact):
                attacks_by_artifact.setdefault(kind, []).append(
                    [attack_id, name, short(relation),
                     short(artifact), definition]
                )

    # 2. For each defense, the attacks on the artifacts it acts on
    rows = []
    for defense, defense_id in graph.subject_objects(d3f["d3fend-id"]):
        for relation, artifact in artifact_links(defense):
            for attack in attacks_by_artifact.get(artifact, []):
                rows.append([
                    str(defense_id).strip(), short(relation),
                    short(artifact), *attack,
                ])

    rows.sort(key=lambda row: (row[0], row[3]))
    with open(MAPPING_FILE, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(COLUMNS)
        writer.writerows(rows)


def get_attack_techniques(technique_id: str) -> list[AttackTechnique]:
    """All ATT&CK techniques mapped to a D3FEND technique, e.g. D3-PT."""
    # Build the table once, then reuse the local copy
    if not MAPPING_FILE.exists():
        _build_mapping_file()

    wanted = technique_id.strip().upper()
    techniques: dict[str, AttackTechnique] = {}
    with open(MAPPING_FILE, encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            if row["D3FEND ID"].upper() != wanted:
                continue
            attack_id = row["ATT&CK ID"]
            if attack_id not in techniques:
                techniques[attack_id] = AttackTechnique(
                    id=attack_id,
                    name=row["ATT&CK Technique"],
                    definition=row["ATT&CK Definition"],
                    links=[],
                )
            link = (
                f"defense {row['D3FEND Relation']} "
                f"{row['D3FEND Artifact']}, attack "
                f"{row['ATT&CK Relation']} {row['ATT&CK Artifact']}"
            )
            if link not in techniques[attack_id].links:
                techniques[attack_id].links.append(link)
    return list(techniques.values())


# Runs only when you execute this module directly
if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1:
        chosen_id = sys.argv[1]
    else:
        chosen_id = input("D3FEND technique ID (for example D3-PT): ")
    found = get_attack_techniques(chosen_id)
    print(f"{len(found)} ATT&CK techniques mapped to {chosen_id}")
    for technique in found:
        print(f"{technique.id}  {technique.name}")
        for link in technique.links:
            print(f"    {link}")
