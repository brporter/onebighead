using SkiaSharp;

namespace OneBigHead.Server.Services.Images;

/// <summary>Owns native decoding, resampling, encoding and pixel-buffer disposal.</summary>
public sealed class SkiaRasterImageCodec : IRasterImageCodec
{
    private const long DecodeByteLimit = 256L * 1024 * 1024;

    public IDecodedRasterImage? Decode(byte[] data, int? targetEdge)
    {
        using var encoded = SKData.CreateCopy(data);
        using var codec = SKCodec.Create(encoded);
        if (codec is null)
        {
            return null;
        }

        var source = codec.Info;
        var decodeInfo = source;
        if (targetEdge is int edge)
        {
            var sourceEdge = Math.Max(source.Width, source.Height);
            if (sourceEdge <= edge)
            {
                return null;
            }
            // Leave room for the final resize. Some formats only support a
            // few discrete decode sizes, so request up to twice the target.
            decodeInfo = source.WithSize(codec.GetScaledDimensions(Math.Min(1f, 2f * edge / sourceEdge)));
        }

        // Check before allocating, including formats that only decode at
        // full size. The caller can preserve the already scanned original.
        if ((long)decodeInfo.Width * decodeInfo.Height > DecodeByteLimit / Math.Max(1, decodeInfo.BytesPerPixel))
        {
            return null;
        }

        SKBitmap? bitmap = new(decodeInfo);
        try
        {
            if (codec.GetPixels(bitmap.Info, bitmap.GetPixels()) != SKCodecResult.Success)
            {
                return null;
            }
            var result = new DecodedImage(bitmap, source.Size);
            bitmap = null;
            return result;
        }
        finally
        {
            bitmap?.Dispose();
        }
    }

    private sealed class DecodedImage(SKBitmap bitmap, SKSizeI sourceSize) : IDecodedRasterImage
    {
        public int Width => sourceSize.Width;
        public int Height => sourceSize.Height;

        public byte[]? ResizeAndEncode(int width, int height, RasterImageFormat format)
        {
            var info = new SKImageInfo(width, height, bitmap.ColorType, bitmap.AlphaType);
            using var resized = bitmap.Resize(info, new SKSamplingOptions(SKCubicResampler.Mitchell));
            if (resized is null) return null;

            var (encoding, quality) = format switch
            {
                RasterImageFormat.Jpeg => (SKEncodedImageFormat.Jpeg, 85),
                RasterImageFormat.Png => (SKEncodedImageFormat.Png, 100),
                RasterImageFormat.Webp => (SKEncodedImageFormat.Webp, 85),
                _ => throw new ArgumentOutOfRangeException(nameof(format))
            };
            using var image = SKImage.FromBitmap(resized);
            using var encoded = image.Encode(encoding, quality);
            return encoded.ToArray();
        }

        public void Dispose() => bitmap.Dispose();
    }
}
