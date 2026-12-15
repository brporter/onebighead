using System.Threading.Channels;

namespace OneBigHead.Server.Services.BulkUpdate;

public class BulkUpdateQueue : IBulkUpdateQueue, IBulkUpdateJobs, IBulkUpdateCollectionLocks
{
    private const int PendingLimit = 8;
    private const int HistoryLimit = 64;
    private static readonly TimeSpan HistoryAge = TimeSpan.FromHours(1);
    private readonly Channel<BulkUpdateJob> _channel = Channel.CreateBounded<BulkUpdateJob>(
        new BoundedChannelOptions(PendingLimit) { SingleReader = true, FullMode = BoundedChannelFullMode.Wait });
    private readonly object _sync = new();
    private readonly Dictionary<Guid, BulkUpdateJob> _jobs = new();
    private readonly Dictionary<int, Guid> _runningCollections = new();
    private readonly Dictionary<(int Workspace, int Collection), Guid> _claims = new();

    public BulkUpdateAdmission TryEnqueue(BulkUpdateJob job)
    {
        lock (_sync)
        {
            CleanupStaleJobs();
            var collection = job.Target.CollectionId;
            if (collection.HasValue && FindActiveJob(collection.Value, job.WorkspaceId) is not null)
            {
                return BulkUpdateAdmission.CollectionBusy;
            }

            _jobs.Add(job.JobId, job);
            if (collection.HasValue)
            {
                _claims[(job.WorkspaceId, collection.Value)] = job.JobId;
            }
            if (_channel.Writer.TryWrite(job))
            {
                return BulkUpdateAdmission.Accepted;
            }
            _jobs.Remove(job.JobId);
            ReleaseClaim(job);
            return BulkUpdateAdmission.QueueFull;
        }
    }

    public ValueTask<BulkUpdateJob> DequeueAsync(CancellationToken cancellationToken)
    {
        return _channel.Reader.ReadAsync(cancellationToken);
    }

    public BulkUpdateJob? GetJob(Guid jobId, int workspaceId)
    {
        lock (_sync)
        {
            CleanupStaleJobs();
            return FindJob(jobId, workspaceId);
        }
    }

    public BulkUpdateJob? GetActiveJobForCollection(int collectionId, int workspaceId)
    {
        lock (_sync)
        {
            return FindActiveJob(collectionId, workspaceId);
        }
    }

    private BulkUpdateJob? FindActiveJob(int collectionId, int workspaceId)
    {
        if (_runningCollections.TryGetValue(collectionId, out var runningId)
            && IsActive(FindJob(runningId, workspaceId)) is { } running)
        {
            return running;
        }

        return _claims.TryGetValue((workspaceId, collectionId), out var claimedId)
            ? IsActive(FindJob(claimedId, workspaceId))
            : null;
    }

    private BulkUpdateJob? FindJob(Guid jobId, int workspaceId) =>
        _jobs.TryGetValue(jobId, out var job) && job.WorkspaceId == workspaceId ? job : null;

    private static BulkUpdateJob? IsActive(BulkUpdateJob? job) =>
        job?.Status is BulkUpdateJobStatus.Queued or BulkUpdateJobStatus.Running ? job : null;

    public void RegisterCollectionLock(int collectionId, Guid jobId)
    {
        lock (_sync)
        {
            _runningCollections[collectionId] = jobId;
        }
    }

    public void ReleaseCollectionLock(int collectionId, Guid jobId)
    {
        lock (_sync)
        {
            ((ICollection<KeyValuePair<int, Guid>>)_runningCollections).Remove(new(collectionId, jobId));
        }
    }

    public void Finish(BulkUpdateJob job)
    {
        lock (_sync)
        {
            ReleaseClaim(job);
            CleanupStaleJobs();
        }
    }

    public void Complete()
    {
        lock (_sync)
        {
            _channel.Writer.TryComplete();
        }
    }

    private void ReleaseClaim(BulkUpdateJob job)
    {
        if (job.Target.CollectionId is int collection)
        {
            var key = (job.WorkspaceId, collection);
            ((ICollection<KeyValuePair<(int, int), Guid>>)_claims).Remove(new(key, job.JobId));
        }
    }

    private void CleanupStaleJobs()
    {
        var cutoff = DateTime.UtcNow - HistoryAge;
        var completed = _jobs.Values
            .Where(job => job.CompletedAt.HasValue)
            .Select(job => (job.JobId, CompletedAt: job.CompletedAt.GetValueOrDefault()))
            .OrderByDescending(job => job.CompletedAt)
            .ToArray();

        foreach (var job in completed.Skip(HistoryLimit).Concat(completed.Take(HistoryLimit)
                     .Where(job => job.CompletedAt < cutoff)))
        {
            _jobs.Remove(job.JobId);
        }
    }
}
