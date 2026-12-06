"""Session trail: each file write carries the diff it made."""
import json

from prismor.runtime.store import _attach_edit_diffs


def test_edit_gets_diff_from_tool_input_and_patch_wins():
    ev_input = {"type": "file_write", "toolTag": "Edit", "artifacts": {},
                "_toolInput": {"file_path": "a.py", "old_string": "x = 1", "new_string": "x = 2"}}
    patch = {"structuredPatch": [{"oldStart": 7, "oldLines": 1, "newStart": 7, "newLines": 1, "lines": ["-x = 1", "+x = 2"]}]}
    ev_patch = {"type": "file_write", "toolTag": "Edit", "artifacts": {"response": json.dumps(patch)},
                "_toolInput": {"file_path": "a.py", "old_string": "x = 1", "new_string": "x = 2"}}
    shell = {"type": "shell", "toolTag": "Bash", "artifacts": {}, "_toolInput": {"command": "ls"}}
    _attach_edit_diffs([ev_input, ev_patch, shell])
    assert "-x = 1" in ev_input["diff"] and "+x = 2" in ev_input["diff"]
    assert ev_patch["diff"][0] == "@@ -7,1 +7,1 @@"
    assert "diff" not in shell
    assert all("_toolInput" not in e for e in (ev_input, ev_patch, shell))


def test_write_is_all_additions_and_long_diffs_are_capped():
    ev = {"type": "file_write", "toolTag": "Write", "artifacts": {},
          "_toolInput": {"file_path": "b.txt", "content": "\n".join(str(i) for i in range(1000))}}
    _attach_edit_diffs([ev])
    assert ev["diff"][0].startswith("@@ previous content not recorded")
    assert len(ev["diff"]) == 400 and ev["diffTruncated"] is True
