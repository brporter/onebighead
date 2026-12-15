namespace OneBigHead.Server.Services.BulkUpdate;

public enum BulkUpdateAdmission
{
    Accepted,
    CollectionBusy,
    QueueFull,
}

public interface IBulkUpdateQueue
{
    BulkUpdateAdmission TryEnqueue(BulkUpdateJob job);
    ValueTask<BulkUpdateJob> DequeueAsync(CancellationToken cancellationToken);
    void Finish(BulkUpdateJob job);
    void Complete();
}
