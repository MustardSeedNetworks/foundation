// SPDX-License-Identifier: BUSL-1.1

package license

// getCPUSerial returns the systemd machine ID.
func getCPUSerial() (string, error) {
	return readMachineID(machineIDPath)
}
