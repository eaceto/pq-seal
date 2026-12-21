# Functions to do the Swift tests on an iOS device. The scripts run.sh and
# run-devices.sh read this file if the variable PQSEAL_IOS_DEVICE has the
# identifier of a device. Then the Swift library uses the Secure Enclave of
# that device, and not the Secure Enclave of this computer.
#
# The tests run in a test app in the folder swift/TestHost. This app is not
# in the repository: the file DEVELOPMENT.md, section 4.2, tells how to make
# it. Here it is a tuist project with the workspace PQSealTestHost, the
# scheme PQSealDeviceTests and the bundle identifier below. The folder
# `interop` in the documents of that app has the files. This file needs
# Xcode and tuist.

ios_bundle=dev.eaceto.libs.pqseal.tests
ios_built=false

ios_copy() {
    xcrun devicectl device copy "$1" --device "$PQSEAL_IOS_DEVICE" --domain-type appDataContainer \
        --domain-identifier "$ios_bundle" --source "$2" --destination "$3" > "$directory/devicectl.txt" 2>&1
}

# Does one test of the Swift suite InteropTests on the device and makes sure
# that it passed. Before the test, the function copies the files of the other
# libraries to the device. After the test, it copies the files that the Swift
# library made to this computer.
swift_test() {
    if [ ! -d "$root/swift/TestHost" ]; then
        echo "The test app for iOS is not in swift/TestHost. See DEVELOPMENT.md, section 4.2."
        exit 1
    fi
    if ! $ios_built; then
        (cd "$root/swift/TestHost" && export PQSEAL_SOURCE=1 && tuist generate --no-open > "$directory/tuist.txt" 2>&1 &&
            xcodebuild build-for-testing -workspace PQSealTestHost.xcworkspace -scheme PQSealDeviceTests \
                -destination "platform=iOS,id=$PQSEAL_IOS_DEVICE" -allowProvisioningUpdates \
                -derivedDataPath "$directory/derived" > "$directory/build.txt" 2>&1) || {
            tail -20 "$directory/build.txt"
            echo "The test app for iOS did not build."
            return 1
        }
        ios_built=true
    fi
    for name in go.json peer-device.json from-peer.json; do
        if [ -s "$directory/$name" ]; then
            ios_copy to "$directory/$name" "Documents/interop/$name" || {
                cat "$directory/devicectl.txt"
                return 1
            }
        fi
    done
    (cd "$root/swift/TestHost" && PQSEAL_SOURCE=1 TEST_RUNNER_PQSEAL_INTEROP_PHASE="$1" xcodebuild test-without-building \
        -workspace PQSealTestHost.xcworkspace -scheme PQSealDeviceTests \
        -destination "platform=iOS,id=$PQSEAL_IOS_DEVICE" -derivedDataPath "$directory/derived" \
        -only-testing:PQSealDeviceTests/InteropTests > "$directory/swift.txt" 2>&1) || true
    grep -q "✔ Test $1() passed" "$directory/swift.txt" || {
        grep -E "(✔|✘) |error" "$directory/swift.txt" || true
        echo "The Swift test $1 did not pass on the iOS device."
        return 1
    }
    case $1 in
        export) ios_copy from "Documents/interop/device.json" "$directory/device.json" ;;
        peerExport) ios_copy from "Documents/interop/for-peer.json" "$directory/for-peer.json" ;;
    esac
}
