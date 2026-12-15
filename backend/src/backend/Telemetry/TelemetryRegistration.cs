using Azure.Monitor.OpenTelemetry.Exporter;
using OpenTelemetry.Exporter;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;

namespace OneBigHead.Server.Telemetry;

internal static class TelemetryRegistration
{
    internal const string MetricsEndpointKey = "OpenTelemetry:MetricsOtlpEndpoint";

    public static WebApplicationBuilder AddApplicationTelemetry(this WebApplicationBuilder builder,
        Action<AzureMonitorExporterOptions>? configureAzureExporter = null)
    {
        if (builder.Environment.IsEnvironment("Testing"))
            return builder;

        // Resolve configuration once for all three signals. Configuration already includes environment variables.
        var endpoint = builder.Configuration["OpenTelemetry:OtlpEndpoint"]
            ?? builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"];
        var connectionString = builder.Configuration["APPLICATIONINSIGHTS_CONNECTION_STRING"];
        var useAzure = !string.IsNullOrWhiteSpace(connectionString);
        var useOtlp = !string.IsNullOrWhiteSpace(endpoint);
        var otlpEndpoint = useOtlp ? new Uri(endpoint!, UriKind.Absolute) : null;
        var metricsEndpoint = GetMetricsEndpoint(builder.Configuration[MetricsEndpointKey]);
        var pushAllSignals = useAzure || useOtlp;
        if (!pushAllSignals && metricsEndpoint is null && !builder.Environment.IsDevelopment())
        {
            return builder;
        }
        Action<AzureMonitorExporterOptions> configureAzure = options =>
        {
            options.ConnectionString = connectionString;
            configureAzureExporter?.Invoke(options);
        };
        Action<OtlpExporterOptions> configureOtlp = options => options.Endpoint = otlpEndpoint!;

        var telemetry = builder.Services.AddOpenTelemetry()
            .ConfigureResource(resource => resource.AddService(DiagnosticsConfig.ServiceName))
            .WithMetrics(metrics =>
            {
                metrics.AddMeter(DiagnosticsConfig.ServiceName, "Npgsql", "Microsoft.EntityFrameworkCore")
                    .AddAspNetCoreInstrumentation()
                    .AddHttpClientInstrumentation()
                    .AddRuntimeInstrumentation();
                if (metricsEndpoint is not null)
                {
                    metrics.AddOtlpExporter(options =>
                    {
                        options.Protocol = OtlpExportProtocol.HttpProtobuf;
                        options.Endpoint = metricsEndpoint;
                    });
                    return;
                }

                if (builder.Environment.IsDevelopment())
                {
                    metrics.AddPrometheusExporter();
                }
                if (useAzure) metrics.AddAzureMonitorMetricExporter(configureAzure);
                if (useOtlp) metrics.AddOtlpExporter(configureOtlp);
            });

        if (!pushAllSignals)
        {
            return builder;
        }

        telemetry.WithTracing(tracing =>
        {
            tracing.AddAspNetCoreInstrumentation(options => options.Filter = ShouldTraceRequest)
                .AddEntityFrameworkCoreInstrumentation()
                .AddHttpClientInstrumentation()
                .AddSource(DiagnosticsConfig.AppActivitySource.Name)
                .AddSource(DiagnosticsConfig.RepositoryActivitySource.Name);

            if (useAzure) tracing.AddAzureMonitorTraceExporter(configureAzure);
            if (useOtlp) tracing.AddOtlpExporter(configureOtlp);
        });
        builder.Logging.AddOpenTelemetry(logging =>
        {
            logging.IncludeScopes = true;
            logging.IncludeFormattedMessage = true;
            if (useAzure) logging.AddAzureMonitorLogExporter(configureAzure);
            if (useOtlp) logging.AddOtlpExporter(configureOtlp);
        });
        return builder;
    }

    private static Uri? GetMetricsEndpoint(string? configured)
    {
        if (string.IsNullOrWhiteSpace(configured))
        {
            return null;
        }
        var endpoint = new Uri(configured, UriKind.Absolute);
        if (endpoint.Scheme is not ("http" or "https") || endpoint.PathAndQuery != "/v1/metrics"
            || endpoint.Fragment.Length != 0 || endpoint.UserInfo.Length != 0)
        {
            throw new ArgumentException("The metrics endpoint must be an HTTP or HTTPS URL ending in /v1/metrics.");
        }
        return endpoint;
    }

    internal static bool ShouldTraceRequest(HttpContext context)
    {
        // Match path segments, so routes such as /healthcare do not disappear from traces.
        return !context.Request.Path.StartsWithSegments("/health", StringComparison.OrdinalIgnoreCase)
            && !context.Request.Path.StartsWithSegments("/assets", StringComparison.OrdinalIgnoreCase);
    }
}
