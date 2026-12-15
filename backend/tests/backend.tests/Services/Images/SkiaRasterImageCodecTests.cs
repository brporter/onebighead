using System.Buffers.Binary;
using OneBigHead.Server.Services.Images;
using SkiaSharp;

namespace OneBigHead.Server.Tests.Services.Images;

public class SkiaRasterImageCodecTests
{
    [Fact]
    public void ReadableImageWithinTheTargetNeedsNoDecode()
    {
        Assert.Null(new SkiaRasterImageCodec().Decode(CreatePng(), 32));
    }

    [Fact]
    public void SampledJpegRetainsOriginalGeometryForTheFinalResize()
    {
        using var source = new SKBitmap(2_000, 500);
        source.Erase(SKColors.CornflowerBlue);
        using var image = SKImage.FromBitmap(source);
        using var jpeg = image.Encode(SKEncodedImageFormat.Jpeg, 90);
        using var decoded = new SkiaRasterImageCodec().Decode(jpeg.ToArray(), 500);
        Assert.NotNull(decoded);
        Assert.Equal((2_000, 500), (decoded.Width, decoded.Height));
        var resized = decoded.ResizeAndEncode(500, 125, RasterImageFormat.Jpeg);
        Assert.NotNull(resized);
        using var bitmap = SKBitmap.Decode(resized);
        Assert.Equal((500, 125), (bitmap.Width, bitmap.Height));
        Assert.InRange(bitmap.GetPixel(250, 62).Blue, 232, 242);
    }

    [Fact]
    public void OversizedFullSizeDecodeIsDeclinedBeforeAllocatingPixels()
    {
        var png = CreatePng();
        BinaryPrimitives.WriteUInt32BigEndian(png.AsSpan(16), 8_300);
        BinaryPrimitives.WriteUInt32BigEndian(png.AsSpan(20), 8_300);
        var crc = uint.MaxValue;
        foreach (var value in png.AsSpan(12, 17))
        {
            crc ^= value;
            for (var bit = 0; bit < 8; bit++)
            {
                crc = (crc >> 1) ^ ((crc & 1) == 0 ? 0 : 0xedb88320U);
            }
        }
        BinaryPrimitives.WriteUInt32BigEndian(png.AsSpan(29), ~crc);
        using var data = SKData.CreateCopy(png);
        using var native = SKCodec.Create(data);
        Assert.NotNull(native);
        Assert.Equal(8_300, native.Info.Width);
        Assert.Null(new SkiaRasterImageCodec().Decode(png, 1920));
    }

    [Theory]
    [InlineData(RasterImageFormat.Jpeg, SKEncodedImageFormat.Jpeg)]
    [InlineData(RasterImageFormat.Png, SKEncodedImageFormat.Png)]
    [InlineData(RasterImageFormat.Webp, SKEncodedImageFormat.Webp)]
    public void Encoding_ProducesTheRequestedFormatAndSize(RasterImageFormat format, SKEncodedImageFormat expectedFormat)
    {
        using var image = new SkiaRasterImageCodec().Decode(CreatePng(), null);
        Assert.NotNull(image);
        Assert.Equal((32, 24), (image.Width, image.Height));
        var encoded = image.ResizeAndEncode(16, 12, format);
        Assert.NotNull(encoded);
        using var data = SKData.CreateCopy(encoded);
        using var codec = SKCodec.Create(data);
        Assert.Equal(expectedFormat, codec.EncodedFormat);
        Assert.Equal((16, 12), (codec.Info.Width, codec.Info.Height));
        using var pixels = SKBitmap.Decode(codec);
        Assert.InRange(pixels.GetPixel(8, 6).Alpha, format == RasterImageFormat.Jpeg ? 255 : 120, 255);
        if (format != RasterImageFormat.Jpeg) Assert.InRange(pixels.GetPixel(8, 6).Alpha, 120, 135);
    }

    [Fact]
    public void Decoding_RejectsUnrecognizedAndEmptyInput()
    {
        var codec = new SkiaRasterImageCodec();
        Assert.Null(codec.Decode([], null));
        Assert.Null(codec.Decode([0, 1, 2, 3], null));
    }

    [Fact]
    public void Decoding_RejectsAnImageWhoseHeaderIsValidButPixelDataIsIncomplete()
    {
        var complete = CreatePng();
        var truncated = complete[..(complete.Length / 2)];
        using var data = SKData.CreateCopy(truncated);
        using var native = SKCodec.Create(data);
        Assert.NotNull(native);
        Assert.Null(new SkiaRasterImageCodec().Decode(truncated, null));
    }

    [Fact]
    public void Resizing_ReturnsNoDataWhenTheNativeResamplerCannotCreateTheRequestedSize()
    {
        using var image = new SkiaRasterImageCodec().Decode(CreatePng(), null);
        Assert.NotNull(image);
        Assert.Null(image.ResizeAndEncode(0, 1, RasterImageFormat.Png));
    }

    [Fact]
    public void Encoding_RejectsAnUndefinedFormat()
    {
        using var image = new SkiaRasterImageCodec().Decode(CreatePng(), null);
        Assert.NotNull(image);
        var error = Assert.Throws<ArgumentOutOfRangeException>(() => image.ResizeAndEncode(16, 12, (RasterImageFormat)99));
        Assert.Equal("format", error.ParamName);
    }

    private static byte[] CreatePng()
    {
        using var bitmap = new SKBitmap(32, 24);
        bitmap.Erase(SKColors.Blue.WithAlpha(128));
        using var image = SKImage.FromBitmap(bitmap);
        using var data = image.Encode(SKEncodedImageFormat.Png, 100);
        return data.ToArray();
    }
}
