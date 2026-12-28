use crate::WinSecError;

pub fn argb_to_rgb(argb: u32) -> [u8; 3] {
    let [_, r, g, b] = argb.to_be_bytes();
    [r, g, b]
}

pub fn system_accent() -> Result<[u8; 3], WinSecError> {
    imp::system_accent()
}

#[cfg(windows)]
mod imp {
    use super::argb_to_rgb;
    use crate::WinSecError;
    use windows_sys::Win32::Graphics::Dwm::DwmGetColorizationColor;

    #[allow(unsafe_code)]
    pub fn system_accent() -> Result<[u8; 3], WinSecError> {
        let mut color: u32 = 0;
        let mut opaque: windows_sys::core::BOOL = 0;
        let hr = unsafe { DwmGetColorizationColor(&mut color, &mut opaque) };
        if hr < 0 {
            return Err(WinSecError::Os {
                call: "DwmGetColorizationColor",
                code: hr,
            });
        }
        Ok(argb_to_rgb(color))
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::WinSecError;

    pub fn system_accent() -> Result<[u8; 3], WinSecError> {
        Err(WinSecError::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ux_8_dwm_colour_drops_the_alpha_byte() {
        assert_eq!(argb_to_rgb(0xC403_0303), [3, 3, 3]);
        assert_eq!(argb_to_rgb(0xFFF5_9E0B), [0xF5, 0x9E, 0x0B]);
    }

    #[cfg(windows)]
    #[test]
    fn ux_8_windows_accent_can_be_read() {
        assert!(system_accent().is_ok(), "{:?}", system_accent());
    }
}
