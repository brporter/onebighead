using System.Threading.Channels;

namespace OneBigHead.Server.Services.BulkUpdate;

/// <summary>Owns queue consumption and host shutdown; job execution has its own service.</summary>
public sealed class BulkUpdateWorker(IBulkUpdateQueue queue, IBulkUpdateProcessor processor,
    ILogger<BulkUpdateWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation("BulkUpdateWorker started");
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var job = await queue.DequeueAsync(stoppingToken);
                try
                {
                    await processor.ProcessAsync(job, stoppingToken);
                }
                finally
                {
                    queue.Finish(job);
                }
            }
            catch (ChannelClosedException)
            {
                break;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception)
            {
                logger.LogError(exception, "Error processing bulk update job");
            }
        }
        logger.LogInformation("BulkUpdateWorker stopped");
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        queue.Complete();
        try
        {
            await (ExecuteTask ?? Task.CompletedTask).WaitAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // The host deadline ended. Base shutdown cancels any remaining work.
        }
        finally
        {
            await base.StopAsync(cancellationToken);
        }
    }
}
