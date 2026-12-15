using Microsoft.Extensions.Logging;
using System.Threading.Channels;
using Moq;
using OneBigHead.Server.Services.BulkUpdate;

namespace OneBigHead.Server.Tests.Services;

public class BulkUpdateWorkerTests
{
    [Fact]
    public async Task Worker_ContinuesAfterQueueAndProcessorFailures_AndStopsWhileWaiting()
    {
        var queue = new Mock<IBulkUpdateQueue>();
        var processor = new Mock<IBulkUpdateProcessor>();
        var logger = new Mock<ILogger<BulkUpdateWorker>>();
        var job = new BulkUpdateJob();
        var waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var completed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        queue.Setup(value => value.Complete()).Callback(() => completed.SetResult());
        var reads = 0;
        queue.Setup(value => value.DequeueAsync(It.IsAny<CancellationToken>())).Returns((CancellationToken token) =>
            new ValueTask<BulkUpdateJob>(ReadAsync(token)));
        async Task<BulkUpdateJob> ReadAsync(CancellationToken token)
        {
            reads++;
            if (reads == 1) throw new InvalidOperationException("Queue failure");
            if (reads <= 3) return job;
            waiting.SetResult();
            await completed.Task.WaitAsync(token);
            throw new ChannelClosedException();
        }
        processor.SetupSequence(value => value.ProcessAsync(job, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new OperationCanceledException("Not host shutdown"))
            .Returns(Task.CompletedTask);
        using var worker = new BulkUpdateWorker(queue.Object, processor.Object, logger.Object);
        await worker.StartAsync(CancellationToken.None);
        await waiting.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await worker.StopAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(worker.ExecuteTask!.IsCompletedSuccessfully);
        processor.Verify(value => value.ProcessAsync(job, It.IsAny<CancellationToken>()), Times.Exactly(2));
        logger.Verify(value => value.Log(LogLevel.Error, It.IsAny<EventId>(), It.IsAny<It.IsAnyType>(),
            It.IsAny<Exception>(), It.IsAny<Func<It.IsAnyType, Exception?, string>>()), Times.Exactly(2));
    }

    [Fact]
    public async Task Worker_StopsAfterProcessorHandlesShutdown_WithoutReadingAnotherJob()
    {
        var queue = new Mock<IBulkUpdateQueue>();
        var processor = new Mock<IBulkUpdateProcessor>();
        var processing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var job = new BulkUpdateJob();
        queue.Setup(value => value.DequeueAsync(It.IsAny<CancellationToken>())).ReturnsAsync(job);
        processor.Setup(value => value.ProcessAsync(job, It.IsAny<CancellationToken>()))
            .Returns(async (BulkUpdateJob _, CancellationToken token) =>
            {
                processing.SetResult();
                try { await Task.Delay(Timeout.Infinite, token); }
                catch (OperationCanceledException) { }
            });
        using var worker = new BulkUpdateWorker(queue.Object, processor.Object, Mock.Of<ILogger<BulkUpdateWorker>>());
        await worker.StartAsync(CancellationToken.None);
        await processing.Task.WaitAsync(TimeSpan.FromSeconds(5));
        using var deadline = new CancellationTokenSource();
        deadline.Cancel();
        await worker.StopAsync(deadline.Token).WaitAsync(TimeSpan.FromSeconds(5));
        await worker.ExecuteTask!.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(worker.ExecuteTask!.IsCompletedSuccessfully);
        queue.Verify(value => value.DequeueAsync(It.IsAny<CancellationToken>()), Times.Once);
        queue.Verify(value => value.Finish(job), Times.Once);
    }

    [Fact]
    public async Task Worker_DrainsAcceptedJobs()
    {
        var queue = new BulkUpdateQueue();
        var processor = new Mock<IBulkUpdateProcessor>();
        var first = new BulkUpdateJob { Target = new(BulkUpdateScope.Collection, CollectionId: 42) };
        var second = new BulkUpdateJob { Target = new(BulkUpdateScope.Collection, CollectionId: 43) };
        Assert.Equal(BulkUpdateAdmission.Accepted, queue.TryEnqueue(first));
        Assert.Equal(BulkUpdateAdmission.Accepted, queue.TryEnqueue(second));
        using var worker = new BulkUpdateWorker(queue, processor.Object, Mock.Of<ILogger<BulkUpdateWorker>>());

        await worker.StartAsync(CancellationToken.None);
        await worker.StopAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));

        processor.Verify(value => value.ProcessAsync(first, It.IsAny<CancellationToken>()), Times.Once);
        processor.Verify(value => value.ProcessAsync(second, It.IsAny<CancellationToken>()), Times.Once);
        Assert.Null(queue.GetActiveJobForCollection(42, 0));
        Assert.Null(queue.GetActiveJobForCollection(43, 0));
    }

    [Fact]
    public async Task Worker_CancelsAnIdleReadAtTheDeadline()
    {
        var queue = new Mock<IBulkUpdateQueue>();
        var waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        queue.Setup(value => value.DequeueAsync(It.IsAny<CancellationToken>()))
            .Returns((CancellationToken token) => new ValueTask<BulkUpdateJob>(WaitForCancellation(token)));
        async Task<BulkUpdateJob> WaitForCancellation(CancellationToken token)
        {
            waiting.SetResult();
            await Task.Delay(Timeout.Infinite, token);
            throw new InvalidOperationException("Unreachable");
        }

        using var worker = new BulkUpdateWorker(queue.Object, Mock.Of<IBulkUpdateProcessor>(),
                                                Mock.Of<ILogger<BulkUpdateWorker>>());
        await worker.StartAsync(CancellationToken.None);
        await waiting.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await worker.StopAsync(new CancellationToken(canceled: true));
        await worker.ExecuteTask!.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(worker.ExecuteTask.IsCompletedSuccessfully);
    }

    [Fact]
    public async Task StopBeforeStartClosesAdmission()
    {
        var queue = new BulkUpdateQueue();
        using var worker = new BulkUpdateWorker(queue, Mock.Of<IBulkUpdateProcessor>(), Mock.Of<ILogger<BulkUpdateWorker>>());
        await worker.StopAsync(CancellationToken.None);
        var job = new BulkUpdateJob { Target = new(BulkUpdateScope.Collection, CollectionId: 42) };
        Assert.Equal(BulkUpdateAdmission.QueueFull, queue.TryEnqueue(job));
        Assert.Null(queue.GetJob(job.JobId, 0));
        Assert.Null(queue.GetActiveJobForCollection(42, 0));
    }
}
