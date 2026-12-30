use anyhow::{Context, Result, ensure};
use image::{GenericImageView, ImageFormat, Pixel, RgbImage, Rgba, codecs::jpeg::JpegEncoder};

pub(super) fn to_jpeg(bytes: Vec<u8>) -> Result<Vec<u8>> {
    let unsupported = "Unsupported image format. Choose a JPEG, PNG, GIF or WebP file.";
    let format = image::guess_format(&bytes).context(unsupported)?;
    ensure!(
        matches!(
            format,
            ImageFormat::Jpeg | ImageFormat::Png | ImageFormat::Gif | ImageFormat::WebP
        ),
        unsupported
    );

    // The still-image decoder reads only the first frame of an animated GIF.
    let image = image::load_from_memory_with_format(&bytes, format)
        .context("Could not decode the image. Choose a valid JPEG, PNG, GIF or WebP file.")?;
    if format == ImageFormat::Jpeg {
        return Ok(bytes);
    }

    let rgb = if image.color().has_alpha() {
        RgbImage::from_fn(image.width(), image.height(), |x, y| {
            let mut white = Rgba([255; 4]);
            white.blend(&image.get_pixel(x, y));
            white.to_rgb()
        })
    } else {
        image.into_rgb8()
    };
    let mut jpeg = Vec::new();
    JpegEncoder::new_with_quality(&mut jpeg, 90)
        .encode_image(&rgb)
        .context("Could not convert the image to JPEG. Choose another image.")?;
    Ok(jpeg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{Frame, RgbaImage, codecs::gif::GifEncoder};
    use std::io::Cursor;

    fn fixture(format: ImageFormat, pixel: [u8; 4]) -> Vec<u8> {
        let image = RgbaImage::from_pixel(16, 8, Rgba(pixel));
        let mut bytes = Cursor::new(Vec::new());
        image.write_to(&mut bytes, format).unwrap();
        bytes.into_inner()
    }

    fn assert_jpeg_color(input: Vec<u8>, expected: [u8; 3]) {
        let jpeg = to_jpeg(input).unwrap();
        let decoded = image::load_from_memory_with_format(&jpeg, ImageFormat::Jpeg)
            .unwrap()
            .into_rgb8();
        assert_eq!(decoded.dimensions(), (16, 8));
        // Allow for rounding and lossy JPEG compression.
        for (actual, expected) in decoded.get_pixel(8, 4).0.into_iter().zip(expected) {
            assert!(actual.abs_diff(expected) <= 3, "{actual} vs {expected}");
        }
    }

    #[test]
    fn preserves_valid_jpeg_bytes() {
        let image = RgbImage::from_pixel(16, 8, image::Rgb([40, 60, 80]));
        let mut jpeg = Vec::new();
        JpegEncoder::new_with_quality(&mut jpeg, 60)
            .encode_image(&image)
            .unwrap();
        assert_eq!(to_jpeg(jpeg.clone()).unwrap(), jpeg);
    }

    #[test]
    fn composites_png_onto_white() {
        for (alpha, expected) in [
            (255, [255, 0, 0]),
            (128, [255, 127, 127]),
            (0, [255, 255, 255]),
        ] {
            assert_jpeg_color(fixture(ImageFormat::Png, [255, 0, 0, alpha]), expected);
        }
    }

    #[test]
    fn converts_webp() {
        assert_jpeg_color(fixture(ImageFormat::WebP, [0, 255, 0, 255]), [0, 255, 0]);
    }

    #[test]
    fn uses_only_the_first_gif_frame() {
        let mut gif = Vec::new();
        let frames = [[0, 0, 255, 255], [255, 0, 0, 255]]
            .map(|pixel| Frame::new(RgbaImage::from_pixel(16, 8, Rgba(pixel))));
        GifEncoder::new(&mut gif).encode_frames(frames).unwrap();
        assert_jpeg_color(gif, [0, 0, 255]);
    }

    #[test]
    fn rejects_invalid_or_unsupported_images() {
        let mut truncated = fixture(ImageFormat::Png, [0, 0, 0, 255]);
        truncated.truncate(16);
        for input in [
            vec![],
            b"not an image".to_vec(),
            b"BMunsupported".to_vec(),
            vec![0xff, 0xd8, 0xff, 0xe0],
            b"GIF89a".to_vec(),
            truncated,
        ] {
            assert!(to_jpeg(input).is_err());
        }
    }
}
