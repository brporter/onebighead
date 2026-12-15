using System.Diagnostics.Metrics;
using System.Diagnostics;

namespace OneBigHead.Server.Telemetry;

public static class DiagnosticsConfig
{
    public const string ServiceName = "OneBigHead.Server";

    private static readonly Meter Application = new(ServiceName);
    public static readonly Counter<long> ImageBytes = Application.CreateCounter<long>("onebighead.image.input", "By");
    public static readonly Counter<long> ImageRequests = Application.CreateCounter<long>("onebighead.image.requests");
    public static readonly Counter<long> BulkJobs = Application.CreateCounter<long>("onebighead.bulk.jobs");
    public static readonly Counter<long> BulkItems = Application.CreateCounter<long>("onebighead.bulk.items");

    public static readonly ActivitySource AppActivitySource = new(ServiceName);
    public static readonly ActivitySource RepositoryActivitySource = new($"{ServiceName}.Repository");
}
