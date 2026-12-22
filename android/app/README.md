# OpenAWDL Android app (prototype)

Thin Kotlin UI over `awdl-lab serve --stdio`. The app never runs as root;
it starts the backend with `su -c "<binary> --stdio --root <files dir>"` and
talks only over that child's stdin/stdout (line-delimited JSON, no socket,
no Binder). See [research/android-app.md](../../research/android-app.md) for
the protocol, threat model and hardware steps.

## Build

```sh
cd android/app
JAVA_HOME=/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home \
  ./gradlew --offline assembleDebug testDebugUnitTest
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

The backend must be cross-built and pushed first:

```sh
B=$HOME/Library/Android/sdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/darwin-x86_64/bin
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$B/aarch64-linux-android30-clang \
CC_aarch64_linux_android=$B/aarch64-linux-android30-clang \
AR_aarch64_linux_android=$B/llvm-ar \
cargo build --release --target aarch64-linux-android -p awdl-lab
adb push target/aarch64-linux-android/release/awdl-lab /data/local/tmp/awdl-lab
adb shell chmod 755 /data/local/tmp/awdl-lab
```

The BLE advertiser is shared by source with `../ble-advertiser` through
`../shared/src/main/kotlin`; edit it there, not in this project.
