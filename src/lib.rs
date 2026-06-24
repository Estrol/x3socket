use std::{io::{Cursor, Read as _, Write as _}, net::TcpStream, sync::Arc};

use byteorder_lite::{ReadBytesExt as _, WriteBytesExt as _};

pub mod cbc_decrypt;
pub mod stateful;

#[repr(C)]
pub struct EstSocket {
    client: TcpStream,
    last_error: Option<std::io::Error>,
    send_stateful: stateful::StatefulXor,
    recv_stateful: stateful::StatefulXor,
    flags: EstSocketFlags,
}

bitflags::bitflags! {
    pub struct EstSocketFlags: u32 {
        const NONE = 0;
        const ENABLE_BLOCKING = 0b00000001;
        const ENABLE_SEND_ENCRYPTION = 0b00000010;
        const ENABLE_RECEIVE_DECRYPTION = 0b00000100;
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ErSocketConnect(address: *const u8, port: i32, flags: u32) -> *mut EstSocket {
    let est_socket_flags = EstSocketFlags::from_bits_truncate(flags);

    let address_str = unsafe { std::ffi::CStr::from_ptr(address as *const i8) }
        .to_str()
        .unwrap();

    let socket = TcpStream::connect(format!("{}:{}", address_str, port)).unwrap();

    if !est_socket_flags.contains(EstSocketFlags::ENABLE_BLOCKING) {
        socket.set_nonblocking(true).unwrap();
    }

    let send_stateful = stateful::StatefulXor::new();
    let recv_stateful = stateful::StatefulXor::new();

    let est_socket = Arc::new(EstSocket { client: socket, last_error: None, send_stateful, recv_stateful, flags: est_socket_flags });
    
    Arc::into_raw(est_socket) as *mut EstSocket
}

#[unsafe(no_mangle)]
pub extern "C" fn EstDestroySocket(socket: *mut EstSocket) {
    unsafe {
        Arc::decrement_strong_count(socket);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn EstSocketIncrementRefCount(socket: *mut EstSocket) {
    unsafe {
        Arc::increment_strong_count(socket);
    }
}

const ERR_INVALID_SOCKET: i64 = -1;
const ERR_SEND_FAILED: i64 = -2;
const ERR_RECEIVE_FAILED: i64 = -3;

pub fn encrypt_data(stateful: &mut stateful::StatefulXor, data: &mut [u8]) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let mut initial_seed = [0u8; 16];

    getrandom::fill(&mut initial_seed)
        .expect("Failed to generate random seed");

    let des_key = cbc_decrypt::Md5AndDes::derive_key(&initial_seed, Some(16))
        .ok_or("Failed to derive DES key")?;

    let raw_data_length = data.len();
    let raw_data_content = data[2..].to_vec();

    let adjusted_length = 8 * ((raw_data_length - 2 + 7) / 8);
    let total_length = 34 + adjusted_length;

    let mut adjusted_data = vec![0xDDu8; adjusted_length];
    adjusted_data[0..raw_data_content.len()].copy_from_slice(&raw_data_content);

    let data = match cbc_decrypt::Md5AndDes::encrypt_with_key(adjusted_data.as_slice(), &des_key) {
        Ok(data) => data,
        Err(err) => return Err(format!("Encryption failed: {}", err).into()),
    };

    let mut writer: Cursor<Vec<u8>> = Cursor::new(Vec::with_capacity(total_length));
    writer.write_u16::<byteorder_lite::LittleEndian>(total_length as u16)?;
    writer.write_all(&initial_seed)?;
    writer.write_all(&data[data.len() - 8..])?;
    writer.write_u32::<byteorder_lite::LittleEndian>((raw_data_length - 2) as u32)?;
    writer.write_u32::<byteorder_lite::LittleEndian>(adjusted_length as u32)?;
    writer.write_all(&data)?;

    let mut result = writer.into_inner();

    stateful.process(&mut result[2..]);

    Ok(result)
}

pub fn decrypt_data(stateful: &mut stateful::StatefulXor, data: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    if data.len() < 34 {
        return Err("Data too short to decrypt".into());
    }

    let length = u16::from_le_bytes([data[0], data[1]]) as usize;
    if data.len() < length {
        return Err("Data length mismatch".into());
    }

    let mut full_data = data[2..length].to_vec();
    stateful.process(&mut full_data);

    let mut cursor = Cursor::new(&full_data);
    let mut initial_seed = [0u8; 16];
    let mut ex_end_block = [0u8; 8];

    cursor.read_exact(&mut initial_seed)?;
    cursor.read_exact(&mut ex_end_block)?;

    let length = cursor.read_u32::<byteorder_lite::LittleEndian>()? as usize;
    let adjusted_length = cursor.read_u32::<byteorder_lite::LittleEndian>()? as usize;

    let mut encrypted_data = vec![0u8; adjusted_length];
    cursor.read_exact(&mut encrypted_data)?;

    if encrypted_data[encrypted_data.len() - 8..] != ex_end_block {
        return Err("End block mismatch".into());
    }

    let des_key = cbc_decrypt::Md5AndDes::derive_key(&initial_seed, Some(16))
        .ok_or("Failed to derive DES key")?;

    let decrypted_data = cbc_decrypt::Md5AndDes::decrypt_with_key(&encrypted_data, &des_key)
        .map_err(|err| format!("Decryption failed: {}", err))?;

    let total_length = length + 2;

    let mut result = vec![0u8; total_length];
    result[0..2].copy_from_slice(&(total_length as u16).to_le_bytes());
    result[2..].copy_from_slice(&decrypted_data[0..length]);

    Ok(result)
}

#[unsafe(no_mangle)]
pub extern "C" fn EstSocketSend(socket: *mut EstSocket, data: *const u8, length: i64) -> i64 {
    unsafe {
        let Some(est_socket) = socket.as_mut() else {
            return ERR_INVALID_SOCKET;
        };

        let data_slice = std::slice::from_raw_parts(data, length as usize).to_vec();
        
        if !est_socket.flags.contains(EstSocketFlags::ENABLE_SEND_ENCRYPTION) {
            match est_socket.client.write(&data_slice) {
                Ok(_) => length,
                Err(err) => {
                    est_socket.last_error = Some(err);
                    ERR_SEND_FAILED
                }
            }
        } else {
            let mut data_to_send = data_slice.clone();
            match encrypt_data(&mut est_socket.send_stateful, &mut data_to_send) {
                Ok(encrypted_data) => {
                    match est_socket.client.write(&encrypted_data) {
                        Ok(_) => length,
                        Err(err) => {
                            est_socket.last_error = Some(err);
                            ERR_SEND_FAILED
                        }
                    }
                },
                Err(err) => {
                    est_socket.last_error = Some(std::io::Error::new(std::io::ErrorKind::Other, err));
                    ERR_SEND_FAILED
                }
            }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn EstSocketSetSendTimeout(socket: *mut EstSocket, timeout_ms: i32) -> i32 {
    unsafe {
        let Some(est_socket) = socket.as_mut() else {
            return ERR_INVALID_SOCKET as i32;
        };

        match est_socket.client.set_write_timeout(Some(std::time::Duration::from_millis(timeout_ms as u64))) {
            Ok(_) => 0,
            Err(err) => {
                est_socket.last_error = Some(err);
                ERR_SEND_FAILED as i32
            }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn EstSocketSetReceiveTimeout(socket: *mut EstSocket, timeout_ms: i32) -> i32 {
    unsafe {
        let Some(est_socket) = socket.as_mut() else {
            return ERR_INVALID_SOCKET as i32;
        };

        match est_socket.client.set_read_timeout(Some(std::time::Duration::from_millis(timeout_ms as u64))) {
            Ok(_) => 0,
            Err(err) => {
                est_socket.last_error = Some(err);
                ERR_RECEIVE_FAILED as i32
            }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn EstSocketReceive(socket: *mut EstSocket, buffer: *mut u8, length: i64) -> i64 {
    unsafe {
        let Some(est_socket) = socket.as_mut() else {
            return ERR_INVALID_SOCKET;
        };

        let buffer_slice = std::slice::from_raw_parts_mut(buffer, length as usize);
        if !est_socket.flags.contains(EstSocketFlags::ENABLE_RECEIVE_DECRYPTION) {
            match est_socket.client.read(buffer_slice) {
                Ok(bytes_received) => bytes_received as i64,
                Err(err) => {
                    est_socket.last_error = Some(err);
                    ERR_RECEIVE_FAILED
                }
            }
        } else {
            let mut temp_buffer = vec![0u8; length as usize];
            match est_socket.client.read(&mut temp_buffer) {
                Ok(bytes_received) => {
                    let decrypted_data = match decrypt_data(&mut est_socket.recv_stateful, &temp_buffer[..bytes_received]) {
                        Ok(data) => data,
                        Err(err) => {
                            est_socket.last_error = Some(std::io::Error::new(std::io::ErrorKind::Other, err));
                            return ERR_RECEIVE_FAILED;
                        }
                    };

                    let copy_length = std::cmp::min(decrypted_data.len(), buffer_slice.len());
                    buffer_slice[..copy_length].copy_from_slice(&decrypted_data[..copy_length]);
                    copy_length as i64
                },
                Err(err) => {
                    est_socket.last_error = Some(err);
                    ERR_RECEIVE_FAILED
                }
            }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn EstSocketGetLastError(socket: *mut EstSocket) -> *const u8 {
    unsafe {
        let Some(est_socket) = socket.as_mut() else {
            return std::ptr::null();
        };

        thread_local! {
            static LAST_ERROR_STRING: std::cell::RefCell<Option<std::ffi::CString>> = std::cell::RefCell::new(None);
        }

        if let Some(err) = est_socket.last_error.take() {
            let error_string = format!("{}", err);
            let c_string = std::ffi::CString::new(error_string).unwrap();
            LAST_ERROR_STRING.with(|last_error| {
                *last_error.borrow_mut() = Some(c_string);
            });
            LAST_ERROR_STRING.with(|last_error| {
                last_error.borrow().as_ref().unwrap().as_ptr() as *const u8
            })
        } else {
            std::ptr::null()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hello_world() {
        unsafe {
            let socket = ErSocketConnect(b"127.0.0.1\0".as_ptr(), 16010);
            if socket.is_null() {
                panic!("Failed to create socket");
            }

            let data = b"\x00\x04\xF1\x03";
            
            EstSocketSetSendTimeout(socket, 5000);
            EstSocketSetReceiveTimeout(socket, 5000);

            if EstSocketSend(socket, data.as_ptr(), data.len() as i64) < 0 {
                let error_ptr = EstSocketGetLastError(socket);
                if !error_ptr.is_null() {
                    let error_cstr = std::ffi::CStr::from_ptr(error_ptr as *const i8);
                    panic!("Send error: {}", error_cstr.to_str().unwrap());
                } else {
                    panic!("Send error: Unknown error");
                }
            }

            let mut buffer = vec![0u8; 1024];
            let bytes_received = EstSocketReceive(socket, buffer.as_mut_ptr(), buffer.len() as i64);
            if bytes_received < 0 {
                let error_ptr = EstSocketGetLastError(socket);
                if !error_ptr.is_null() {
                    let error_cstr = std::ffi::CStr::from_ptr(error_ptr as *const i8);
                    panic!("Receive error: {}", error_cstr.to_str().unwrap());
                } else {
                    panic!("Receive error: Unknown error");
                }
            }

            assert!(bytes_received > 0, "No data received");
            assert!(buffer[0] == 0x00, "Unexpected response: {:?}", &buffer[..bytes_received as usize]);

            EstDestroySocket(socket);
        }
    }
}