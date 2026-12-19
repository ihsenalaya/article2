# Acquisition notes

Admission `20261219T073746Z-solo` stopped before any Pod or namespace was created. A Kubernetes node image entry had a null name list. The inventory reader expected an array and stopped. The power supervisor requested deallocation. The corrected admission reads the cached CRI image digest as in A3. The cache regression test covers missing and null aliases. The worker image, positive workload and measurement criteria did not change.
