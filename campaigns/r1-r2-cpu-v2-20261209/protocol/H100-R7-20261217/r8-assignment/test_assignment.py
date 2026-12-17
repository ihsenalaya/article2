"""Synthetic records only. No kernel, Pod, CUDA, cloud or network calls."""
import json
import unittest

import assignment as a

UID = "00000000-0000-4000-8000-000000000001"
OTHER = "00000000-0000-4000-8000-000000000002"
GPU = "GPU-" + OTHER
CID = "a" * 64


def fixtures():
    pod = dict(kind="Pod", apiVersion="v1", metadata=dict(namespace="test", name="probe", uid=UID),
               spec=dict(runtimeClassName="nvidia", nodeName="worker",
                         containers=[dict(name="cuda", image=a.v["IMAGE"], resources=dict(limits={a.GPU: "1"}))]),
               status=dict(phase="Running", containerStatuses=[dict(name="cuda", restartCount=0,
                     state={"running": {"startedAt": "2020-01-01T00:00:00Z"}},
                     imageID=a.v["IMAGE"], containerID="containerd://" + CID)]))
    parent = "kubepods-besteffort-pod" + UID.replace("-", "_") + ".slice"
    cg = "0::/kubepods.slice/kubepods-besteffort.slice/" + parent + "/cri-containerd-" + CID + ".scope\n4200\n"
    labels = {"io.kubernetes." + k: v for k, v in (("pod.name", "probe"), ("pod.namespace", "test"),
               ("pod.uid", UID), ("container.name", "cuda"))}
    cri = dict(info=dict(pid=81, runtimeSpec=dict(linux=dict(cgroupsPath=parent + ":cri-containerd:" + CID))),
               status=dict(labels=labels, id=CID, state="CONTAINER_RUNNING", metadata=dict(name="cuda"),
                           startedAt="100", imageRef=a.v["IMAGE"]))
    cp = dict(Data=dict(PodDeviceEntries=[dict(ResourceName=a.GPU, PodUID=UID, ContainerName="cuda",
                                              DeviceIDs={"0": [GPU]})]))
    rows = {"pod.json": json.dumps(pod), "cri.json": json.dumps(cri), "checkpoint": json.dumps(cp),
            "gpu.uuid": GPU + "\n", "cgroup": cg,
            "pod.log": json.dumps(dict(uuid_sha256=a.v["digest"](GPU.encode("ascii"))))}
    for key, original in (("pod-end.json", "pod.json"), ("cri-end.json", "cri.json"), ("cgroup-end", "cgroup"),
                          ("gpu-end.uuid", "gpu.uuid"), ("checkpoint-end", "checkpoint")):
        rows[key] = rows[original].encode()
    return rows


class Continuity(unittest.TestCase):
    def setUp(self):
        self.rows = fixtures()

    def reject(self):
        report = a.verify_pair(self.rows)
        self.assertEqual(report["status"], "rejected")
        self.assertFalse(report["double_read_consistent"])
        self.assertNotIn(UID, json.dumps(report))

    def test_two_reads_are_never_admission(self):
        report = a.verify_pair(self.rows, expected_uid=UID)
        self.assertTrue(report["double_read_consistent"] and report["cuda_uuid_correlated"])
        self.assertFalse(report["admission"] or report["current_liveness_proven"] or report["attestation_verified"])
        self.assertNotIn(GPU, json.dumps(report))

    def test_historical_shape(self):
        result = a.verify_pair({k: self.rows[k] for k in a.CORE})
        self.assertEqual(result["status"], "incomplete")
        self.assertTrue(result["pod_and_leaf_pair"])
        self.assertEqual(result["missing"], list(a.SECOND))
        self.assertFalse(result["double_read_consistent"])

    def test_deleted_pod_with_retained_checkpoint(self):
        self.rows["pod-end.json"] = json.dumps(dict(kind="Status", status="Failure", code=404))
        self.reject()

    def test_deleting_but_running(self):
        p = json.loads(self.rows["pod-end.json"])
        p["metadata"]["deletionTimestamp"] = "2020-01-01T00:01:00Z"
        self.rows["pod-end.json"] = json.dumps(p)
        self.reject()

    def test_missing_final_observation(self):
        del self.rows["pod-end.json"]
        self.reject()

    def test_reused_name_new_uid(self):
        self.rows["pod-end.json"] = self.rows["pod.json"].replace(UID, OTHER)
        self.reject()

    def test_wrong_expected_uid(self):
        self.assertEqual(a.verify_pair(self.rows, expected_uid=OTHER)["reason"], "unexpected_uid")

    def test_terminal_status(self):
        self.rows["pod-end.json"] = self.rows["pod.json"].replace("Running", "Succeeded")
        self.reject()

    def test_restarted_container(self):
        self.rows["pod-end.json"] = self.rows["pod.json"].replace(CID, "b" * 64)
        self.reject()

    def test_stale_checkpoint_uid(self):
        self.rows["checkpoint-end"] = self.rows["checkpoint"].replace(UID, OTHER)
        self.reject()

    def test_duplicate_checkpoint(self):
        cp = json.loads(self.rows["checkpoint"])
        cp["Data"]["PodDeviceEntries"] *= 2
        self.rows["checkpoint"] = json.dumps(cp)
        self.reject()

    def test_different_gpu(self):
        self.rows["checkpoint-end"] = self.rows["checkpoint"].replace(GPU, "GPU-" + UID)
        self.reject()

    def test_host_gpu_changed(self):
        self.rows["gpu-end.uuid"] = "GPU-" + UID
        self.reject()

    def test_cuda_mismatch(self):
        self.rows["pod.log"] = json.dumps(dict(uuid_sha256="b" * 64))
        self.reject()

    def test_leaf_reused(self):
        self.rows["cgroup-end"] = self.rows["cgroup"].replace("4200", "4201")
        self.reject()

    def test_pid_drift(self):
        self.rows["cri-end.json"] = self.rows["cri.json"].replace('"pid": 81', '"pid": 82')
        self.reject()

    def test_cri_stopped(self):
        self.rows["cri-end.json"] = self.rows["cri.json"].replace("CONTAINER_RUNNING", "CONTAINER_EXITED")
        self.reject()

    def test_mismatched_cri_leaf(self):
        self.rows["cri-end.json"] = self.rows["cri.json"].replace("cri-containerd:", "other:")
        self.reject()

    def test_checkpoint_alone(self):
        self.assertEqual(a.verify_pair({"checkpoint": self.rows["checkpoint"]})["status"], "rejected")

    def test_single_read_never_copied(self):
        for k in a.SECOND:
            result = a.verify_pair({key: value for key, value in self.rows.items() if key != k})
            self.assertEqual(result["missing"], [k])
            self.assertFalse(result["double_read_consistent"])

    def test_malformed_input(self):
        self.rows["pod.json"] = '{"kind":"Pod","kind":"Pod"}'
        self.reject()


if __name__ == "__main__":
    unittest.main()
