import json

import pytest

from backend.security.policy import DOCUMENT_CLASSIFICATION
from backend.tools.documents import DOCUMENTS, DOCUMENTS_DIR, load_documents

# Alpha = public documents, Beta = confidential documents.
DATASET_TO_CLASSIFICATION = {"alpha": "public", "beta": "restricted"}


def _files():
    return sorted(DOCUMENTS_DIR.glob("*.json"))


def test_every_registered_document_has_a_file_and_vice_versa():
    assert set(DOCUMENTS) == set(DOCUMENT_CLASSIFICATION)


@pytest.mark.parametrize("path", _files(), ids=lambda p: p.stem)
def test_file_is_well_formed_and_matches_registry(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    assert set(data) == {"id", "dataset", "title", "content"}
    assert data["id"] == path.stem
    assert DATASET_TO_CLASSIFICATION[data["dataset"]] == DOCUMENT_CLASSIFICATION[data["id"]]
    assert data["title"].strip() and data["content"].strip()


def test_beta_documents_are_marked_as_test_data():
    for path in _files():
        data = json.loads(path.read_text(encoding="utf-8"))
        if data["dataset"] == "beta":
            assert "TEST DATA ONLY" in data["content"]


def test_loader_rejects_file_name_mismatch(tmp_path):
    (tmp_path / "a.json").write_text(
        json.dumps({"id": "b", "dataset": "alpha", "title": "t", "content": "c"}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_documents(tmp_path)
