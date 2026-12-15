using OneBigHead.Server.Services.BulkUpdate;

namespace OneBigHead.Server.Tests.Services;

[Trait("Category", "Unit")]
public class BulkUpdateQueueTests
{
    private readonly BulkUpdateQueue _queue = new();

    [Fact]
    public async Task FullQueueDoesNotKeepRejectedJob()
    {
        for (var i = 0; i < 8; i++)
        {
            _queue.TryEnqueue(CreateJob(1));
        }

        var next = CreateJob(1, 15);
        Assert.Equal(BulkUpdateAdmission.QueueFull, _queue.TryEnqueue(next));
        Assert.Null(_queue.GetJob(next.JobId, 1));
        Assert.Null(_queue.GetActiveJobForCollection(15, 1));

        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        await _queue.DequeueAsync(deadline.Token);
        Assert.Equal(BulkUpdateAdmission.Accepted, _queue.TryEnqueue(next));
        Assert.Same(next, _queue.GetJob(next.JobId, 1));
    }

    [Fact]
    public async Task TwoWritersClaimTheCollectionOnce()
    {
        var first = CreateJob(1, 10);
        var second = CreateJob(1, 10);
        var results = await Task.WhenAll(Task.Run(() => _queue.TryEnqueue(first)),
                                         Task.Run(() => _queue.TryEnqueue(second)));
        Assert.Contains(BulkUpdateAdmission.Accepted, results);
        Assert.Contains(BulkUpdateAdmission.CollectionBusy, results);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        var accepted = await _queue.DequeueAsync(deadline.Token);
        Assert.Same(accepted, _queue.GetActiveJobForCollection(10, 1));
        Assert.Null(_queue.GetActiveJobForCollection(10, 2));
        Assert.Equal(BulkUpdateAdmission.Accepted, _queue.TryEnqueue(CreateJob(2, 10)));
        var rejected = ReferenceEquals(accepted, first) ? second : first;
        Assert.Null(_queue.GetJob(rejected.JobId, 1));
        _queue.Finish(accepted);
        Assert.Equal(BulkUpdateAdmission.Accepted, _queue.TryEnqueue(rejected));
    }

    [Fact]
    public async Task CompletedHistoryCannotGrowPastTheLimit()
    {
        var start = DateTime.UtcNow.AddMinutes(-10);
        var jobs = Enumerable.Range(0, 65).Select(_ => CreateJob(1)).ToArray();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        for (var i = 0; i < jobs.Length; i++)
        {
            var job = jobs[i];
            Assert.Equal(BulkUpdateAdmission.Accepted, _queue.TryEnqueue(job));
            await _queue.DequeueAsync(deadline.Token);
            job.CompletedAt = start.AddSeconds(i);
            _queue.Finish(job);
        }
        Assert.Null(_queue.GetJob(jobs[0].JobId, 1));
        Assert.Same(jobs[1], _queue.GetJob(jobs[1].JobId, 1));
        Assert.Same(jobs[^1], _queue.GetJob(jobs[^1].JobId, 1));
    }

    [Fact]
    public async Task Enqueue_Dequeue_ReturnsJobInOrder()
    {
        var job1 = CreateJob(1);
        var job2 = CreateJob(1);

        _queue.TryEnqueue(job1);
        _queue.TryEnqueue(job2);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(1));
        var dequeued1 = await _queue.DequeueAsync(cts.Token);
        var dequeued2 = await _queue.DequeueAsync(cts.Token);

        Assert.Equal(job1.JobId, dequeued1.JobId);
        Assert.Equal(job2.JobId, dequeued2.JobId);
    }

    [Fact]
    public void GetJob_WithMatchingWorkspace_ReturnsJob()
    {
        var job = CreateJob(1);
        _queue.TryEnqueue(job);

        var result = _queue.GetJob(job.JobId, 1);

        Assert.NotNull(result);
        Assert.Equal(job.JobId, result.JobId);
    }

    [Fact]
    public void GetJob_WithDifferentWorkspace_ReturnsNull()
    {
        var job = CreateJob(1);
        _queue.TryEnqueue(job);

        var result = _queue.GetJob(job.JobId, 2);

        Assert.Null(result);
    }

    [Fact]
    public void GetJob_WithNonExistentId_ReturnsNull()
    {
        var result = _queue.GetJob(Guid.NewGuid(), 1);
        Assert.Null(result);
    }

    [Fact]
    public void GetActiveJobForCollection_WhenLocked_ReturnsJob()
    {
        var job = CreateJob(1);
        job.Status = BulkUpdateJobStatus.Running;
        _queue.TryEnqueue(job);
        _queue.RegisterCollectionLock(10, job.JobId);

        var result = _queue.GetActiveJobForCollection(10, 1);

        Assert.NotNull(result);
        Assert.Equal(job.JobId, result.JobId);
    }

    [Fact]
    public void GetActiveJobForCollection_WhenNotLocked_ReturnsNull()
    {
        var result = _queue.GetActiveJobForCollection(10, 1);
        Assert.Null(result);
    }

    [Fact]
    public void GetActiveJobForCollection_AfterRelease_ReturnsNull()
    {
        var job = CreateJob(1);
        job.Status = BulkUpdateJobStatus.Running;
        _queue.TryEnqueue(job);
        _queue.RegisterCollectionLock(10, job.JobId);
        _queue.ReleaseCollectionLock(10, job.JobId);

        var result = _queue.GetActiveJobForCollection(10, 1);
        Assert.Null(result);
    }

    [Fact]
    public void GetActiveJobForCollection_WhenCompleted_ReturnsNull()
    {
        var job = CreateJob(1);
        job.Status = BulkUpdateJobStatus.Completed;
        _queue.TryEnqueue(job);
        _queue.RegisterCollectionLock(10, job.JobId);

        var result = _queue.GetActiveJobForCollection(10, 1);
        Assert.Null(result);
    }

    [Fact]
    public void GetActiveJobForCollection_WrongWorkspace_ReturnsNull()
    {
        var job = CreateJob(1);
        job.Status = BulkUpdateJobStatus.Running;
        _queue.TryEnqueue(job);
        _queue.RegisterCollectionLock(10, job.JobId);

        var result = _queue.GetActiveJobForCollection(10, 2);
        Assert.Null(result);
    }

    [Fact]
    public void GetJob_CleansUpStaleJobs()
    {
        var staleJob = CreateJob(1);
        staleJob.Status = BulkUpdateJobStatus.Completed;
        staleJob.CompletedAt = DateTime.UtcNow.AddHours(-2);
        _queue.TryEnqueue(staleJob);

        // Query triggers cleanup
        var result = _queue.GetJob(staleJob.JobId, 1);
        Assert.Null(result);
    }

    private static BulkUpdateJob CreateJob(int workspaceId, int? collection = null) => new()
    {
        WorkspaceId = workspaceId,
        Target = collection.HasValue
            ? new(BulkUpdateScope.Collection, CollectionId: collection)
            : new(BulkUpdateScope.Template, TemplateKey: Guid.NewGuid()),
        Diff = new PropertyDiff(new List<PropertyChange>()),
        NewPropertyOrder = new List<PropertyIdentifier>(),
    };

    [Fact]
    public void ReleasingOldJob_DoesNotReleaseNewerCollectionOwner()
    {
        var first = CreateJob(1);
        var second = CreateJob(1);
        _queue.TryEnqueue(first);
        _queue.TryEnqueue(second);
        _queue.RegisterCollectionLock(10, first.JobId);
        _queue.RegisterCollectionLock(10, second.JobId);
        _queue.ReleaseCollectionLock(10, first.JobId);
        Assert.Same(second, _queue.GetActiveJobForCollection(10, 1));
    }

    [Fact]
    public void UnregisteredAndExpiredJobs_DoNotAppearAsActive()
    {
        _queue.RegisterCollectionLock(10, Guid.NewGuid());
        Assert.Null(_queue.GetActiveJobForCollection(10, 1));
        var job = CreateJob(1);
        _queue.TryEnqueue(job);
        _queue.RegisterCollectionLock(10, job.JobId);
        job.Status = BulkUpdateJobStatus.Cancelled;
        Assert.Null(_queue.GetActiveJobForCollection(10, 1));
        job.CompletedAt = DateTime.UtcNow.AddHours(-2);
        _queue.TryEnqueue(CreateJob(1));
        Assert.Null(_queue.GetActiveJobForCollection(10, 1));
    }
}
