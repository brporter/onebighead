namespace OneBigHead.Server.Services.Images;

public enum RasterImageFormat { Jpeg, Png, Webp }

public interface IRasterImageCodec
{
    /// <summary>Decodes only if resizing is needed when a target edge is provided.</summary>
    IDecodedRasterImage? Decode(byte[] data, int? targetEdge);
}

public interface IDecodedRasterImage : IDisposable
{
    int Width { get; }
    int Height { get; }

    /// <summary>Returns encoded pixels at the requested size, or null if resizing fails.</summary>
    byte[]? ResizeAndEncode(int width, int height, RasterImageFormat format);
}
