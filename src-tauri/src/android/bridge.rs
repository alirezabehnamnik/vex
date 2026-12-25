//! The calls between Rust and `Bridge.kt`, both ways. Kotlin's side has the same
//! names.

use std::io::ErrorKind;
use std::sync::OnceLock;
use std::time::Duration;

use jni::errors::Result as JniResult;
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jlong, jstring};
use jni::{JNIEnv, JavaVM};
use serde_json::Value;
use vex_core::store::{Protector, StoreError};

use super::{Folders, connect_last, core, has_last, launcher, start};
use crate::apps::App;
use crate::commands::Clipboard;
use crate::language::text;

struct Kotlin {
    vm: JavaVM,
    /// Kept, because a thread of Rust's own cannot find the app's classes.
    class: GlobalRef,
}

static KOTLIN: OnceLock<Kotlin> = OnceLock::new();

fn call<T>(
    work: impl for<'l> FnOnce(&mut JNIEnv<'l>, &JClass<'static>) -> JniResult<T>,
) -> JniResult<T> {
    let kotlin = KOTLIN
        .get()
        .ok_or(jni::errors::Error::JavaVMMethodNotFound(
            "Bridge was not started",
        ))?;
    let mut env = kotlin.vm.attach_current_thread()?;
    let class: &JClass<'static> = kotlin.class.as_obj().into();
    let result = env.with_local_frame(8, |env| work(env, class));
    if env.exception_check()? {
        env.exception_describe()?;
        env.exception_clear()?;
    }
    result
}

/// The string, or `None` for null.
fn string(env: &mut JNIEnv, value: JObject) -> JniResult<Option<String>> {
    if value.is_null() {
        return Ok(None);
    }
    Ok(Some(env.get_string(&JString::from(value))?.into()))
}

fn answer(name: &str) -> JniResult<Option<String>> {
    call(|env, class| {
        let value = env
            .call_static_method(class, name, "()Ljava/lang/String;", &[])?
            .l()?;
        string(env, value)
    })
}

/// Whether Android lets Vex open a VPN. Asks the user if need be, and blocks
/// until they have answered.
pub fn consent() -> bool {
    call(|env, class| env.call_static_method(class, "consent", "()Z", &[])?.z()).unwrap_or(false)
}

/// Starts sing-box in the VPN service, in the place of what runs there. Blocks
/// until the VPN is open. The error is as the engine printed it.
pub fn start_vpn(session: i64, config: &str) -> Result<(), String> {
    let failure = call(|env, class| {
        let config = env.new_string(config)?;
        let value = env
            .call_static_method(
                class,
                "startVpn",
                "(JLjava/lang/String;)Ljava/lang/String;",
                &[JValue::Long(session), JValue::Object(&config)],
            )?
            .l()?;
        string(env, value)
    });
    match failure {
        Ok(None) => Ok(()),
        Ok(Some(failure)) => Err(failure),
        Err(error) => Err(error.to_string()),
    }
}

pub fn stop_vpn(session: i64) {
    let _ = call(|env, class| {
        env.call_static_method(class, "stopVpn", "(J)V", &[JValue::Long(session)])
            .map(drop)
    });
}

/// Milliseconds until `url` answers through a sing-box with `config`, which runs
/// for this alone. Blocks.
pub fn latency(config: &str, url: &str, limit: Duration) -> Result<u32, String> {
    let result = call(|env, class| {
        let config = env.new_string(config)?;
        let url = env.new_string(url)?;
        let limit = limit.as_millis() as jlong;
        let value = env
            .call_static_method(
                class,
                "latency",
                "(Ljava/lang/String;Ljava/lang/String;J)Ljava/lang/String;",
                &[
                    JValue::Object(&config),
                    JValue::Object(&url),
                    JValue::Long(limit),
                ],
            )?
            .l()?;
        string(env, value)
    });
    let result = result.map_err(|error| error.to_string())?;
    let result: Value = serde_json::from_str(&result.unwrap_or_default()).unwrap_or_default();
    match result["ms"].as_u64() {
        Some(ms) => Ok(u32::try_from(ms).unwrap_or(u32::MAX)),
        None => Err(result["error"].as_str().unwrap_or("no result").into()),
    }
}

/// Asks the user to add the tile, and blocks until they have answered. Whether
/// it is there now.
pub fn add_tile() -> bool {
    call(|env, class| env.call_static_method(class, "addTile", "()Z", &[])?.z()).unwrap_or(false)
}

/// Returns at once: the caller holds the connection.
pub fn state_changed(status: &str, title: &str, server: &str, action: &str) {
    let _ = call(|env, class| {
        let texts = [status, title, server, action]
            .into_iter()
            .map(|text| env.new_string(text))
            .collect::<JniResult<Vec<_>>>()?;
        let args: Vec<_> = texts.iter().map(|text| JValue::Object(text)).collect();
        env.call_static_method(
            class,
            "stateChanged",
            "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
            &args,
        )
        .map(drop)
    });
}

pub fn installed_apps() -> Vec<App> {
    answer("installedApps")
        .ok()
        .flatten()
        .and_then(|json| serde_json::from_str(&json).ok())
        .unwrap_or_default()
}

/// `None` if no such app is installed.
pub fn app_info(package: &str) -> Option<App> {
    let json = call(|env, class| {
        let package = env.new_string(package)?;
        let value = env
            .call_static_method(
                class,
                "appInfo",
                "(Ljava/lang/String;)Ljava/lang/String;",
                &[JValue::Object(&package)],
            )?
            .l()?;
        string(env, value)
    });
    serde_json::from_str(&json.ok()??).ok()
}

/// Whether Android lets Vex open its installer. Sends the user to the setting
/// if not, and blocks until they are back.
pub fn may_install() -> bool {
    call(|env, class| env.call_static_method(class, "mayInstall", "()Z", &[])?.z()).unwrap_or(false)
}

/// Opens Android's installer with the app at `path`, now or once Vex is in
/// front. False if the phone has none.
pub fn install(path: &str) -> bool {
    call(|env, class| {
        let path = env.new_string(path)?;
        env.call_static_method(
            class,
            "install",
            "(Ljava/lang/String;)Z",
            &[JValue::Object(&path)],
        )?
        .z()
    })
    .unwrap_or(false)
}

/// Opens a web page in the phone's browser.
pub fn open_page(url: &str) -> bool {
    call(|env, class| {
        let url = env.new_string(url)?;
        env.call_static_method(
            class,
            "openPage",
            "(Ljava/lang/String;)Z",
            &[JValue::Object(&url)],
        )?
        .z()
    })
    .unwrap_or(false)
}

pub struct PhoneClipboard;

impl Clipboard for PhoneClipboard {
    fn text(&self) -> Option<String> {
        answer("clipboard").ok()?
    }
}

/// Encrypts with a key that never leaves Android's Keystore.
pub struct Keystore;

impl Keystore {
    /// `Ok(None)` if Kotlin gave back null.
    fn run(&self, name: &str, data: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        call(|env, class| {
            let data = env.byte_array_from_slice(data)?;
            let value = env
                .call_static_method(class, name, "([B)[B", &[JValue::Object(&data)])?
                .l()?;
            if value.is_null() {
                return Ok(None);
            }
            env.convert_byte_array(JByteArray::from(value)).map(Some)
        })
        .map_err(|_| StoreError::Io(ErrorKind::Other))
    }
}

impl Protector for Keystore {
    fn protect(&self, data: &[u8]) -> Result<Vec<u8>, StoreError> {
        self.run("seal", data)?.ok_or(StoreError::Protect)
    }

    fn unprotect(&self, data: &[u8]) -> Result<Vec<u8>, StoreError> {
        self.run("open", data)?.ok_or(StoreError::Protect)
    }
}

fn argument(env: &mut JNIEnv, value: &JString) -> String {
    env.get_string(value).map(Into::into).unwrap_or_default()
}

/// Loads the data. Returns why it could not, or null.
#[unsafe(no_mangle)]
extern "system" fn Java_ir_reyden_vex_Bridge_init(
    mut env: JNIEnv,
    this: JObject,
    files: JString,
    engines: JString,
    rules: JString,
) -> jstring {
    if KOTLIN.get().is_none() {
        let found = env.get_java_vm().and_then(|vm| {
            let class = env.get_object_class(&this)?;
            let class = env.new_global_ref(class)?;
            Ok(Kotlin { vm, class })
        });
        if let Ok(kotlin) = found {
            let _ = KOTLIN.set(kotlin);
        }
    }
    let folders = Folders {
        files: argument(&mut env, &files).into(),
        engines: argument(&mut env, &engines).into(),
        rules: argument(&mut env, &rules).into(),
    };
    let failure = start(folders).err().map(|error| {
        let detail = error.detail.unwrap_or_default();
        format!("{} {detail}", error.code)
    });
    match failure.map(|failure| env.new_string(failure)) {
        Some(Ok(failure)) => failure.into_raw(),
        _ => std::ptr::null_mut(),
    }
}

/// Blocks until connected or failed.
#[unsafe(no_mangle)]
extern "system" fn Java_ir_reyden_vex_Bridge_connectLast(_: JNIEnv, _: JObject) {
    connect_last();
}

#[unsafe(no_mangle)]
extern "system" fn Java_ir_reyden_vex_Bridge_disconnect(_: JNIEnv, _: JObject) {
    if let Some(ctx) = core() {
        ctx.connection.disconnect();
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_ir_reyden_vex_Bridge_hasLast(_: JNIEnv, _: JObject) -> jboolean {
    has_last().into()
}

#[unsafe(no_mangle)]
extern "system" fn Java_ir_reyden_vex_Bridge_tileText(
    mut env: JNIEnv,
    _: JObject,
    key: JString,
) -> jstring {
    let text = text("tile", &argument(&mut env, &key));
    match env.new_string(text) {
        Ok(text) => text.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Bytes per second.
#[unsafe(no_mangle)]
extern "system" fn Java_ir_reyden_vex_Bridge_onTraffic(
    _: JNIEnv,
    _: JObject,
    session: jlong,
    up: jlong,
    down: jlong,
) {
    launcher::traffic(session, up.max(0) as u64, down.max(0) as u64);
}

/// The connection list, in the shape of the Clash API's.
#[unsafe(no_mangle)]
extern "system" fn Java_ir_reyden_vex_Bridge_onConnections(
    mut env: JNIEnv,
    _: JObject,
    session: jlong,
    list: JString,
) {
    if let Ok(list) = serde_json::from_str(&argument(&mut env, &list)) {
        launcher::connections(session, &list);
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_ir_reyden_vex_Bridge_onLog(
    mut env: JNIEnv,
    _: JObject,
    session: jlong,
    line: JString,
) {
    launcher::log(session, argument(&mut env, &line));
}

/// The VPN ended by itself. `reason` is null if Android or the user took it.
#[unsafe(no_mangle)]
extern "system" fn Java_ir_reyden_vex_Bridge_onStopped(
    mut env: JNIEnv,
    _: JObject,
    session: jlong,
    reason: JString,
) {
    let reason = (!reason.is_null()).then(|| argument(&mut env, &reason));
    launcher::stopped(session, reason);
}
