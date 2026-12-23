package runtime

import "sync"

// WorkerCapacity is shared by all profiles and both active and staged runtimes.
// It accounts for configured ceilings, not a transient low RSS observation.
// A killed child keeps its allocation until Wait and resource cleanup finish.
type WorkerCapacity struct {
	mu            sync.Mutex
	maximum, used WorkerCapacityUsage
}

type WorkerCapacityUsage struct {
	Workers           uint32
	MemoryBytes, PIDs uint64
}

func NewWorkerCapacity(maximum WorkerCapacityUsage) (*WorkerCapacity, error) {
	if maximum.Workers < 1 || maximum.Workers > 32 || maximum.MemoryBytes < 16<<20 || maximum.MemoryBytes > 64<<30 || maximum.PIDs < 8 || maximum.PIDs > 32768 {
		return nil, ErrResource
	}
	return &WorkerCapacity{maximum: maximum}, nil
}

type workerAllocation struct {
	once   sync.Once
	owner  *WorkerCapacity
	limits ProcessLimits
}

func (c *WorkerCapacity) reserve(l ProcessLimits) (*workerAllocation, error) {
	a, err := c.reserveSet([]ProcessLimits{l})
	if err != nil {
		return nil, err
	}
	return a[0], nil
}

// Reserve the complete stage before starting its first process. All profiles
// compete atomically against the same active+staged ceiling.
func (c *WorkerCapacity) reserveSet(limits []ProcessLimits) ([]*workerAllocation, error) {
	if c == nil || len(limits) < 1 || len(limits) > 32 {
		return nil, ErrResource
	}
	var total WorkerCapacityUsage
	for _, l := range limits {
		if l.Validate() != nil {
			return nil, ErrResource
		}
		total.Workers++
		total.MemoryBytes += l.MemoryBytes
		total.PIDs += uint64(l.PIDs)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if total.Workers > c.maximum.Workers-c.used.Workers || total.MemoryBytes > c.maximum.MemoryBytes-c.used.MemoryBytes || total.PIDs > c.maximum.PIDs-c.used.PIDs {
		return nil, ErrResource
	}
	c.used.Workers += total.Workers
	c.used.MemoryBytes += total.MemoryBytes
	c.used.PIDs += total.PIDs
	out := make([]*workerAllocation, len(limits))
	for i, l := range limits {
		out[i] = &workerAllocation{owner: c, limits: l}
	}
	return out, nil
}

func (a *workerAllocation) release() {
	if a == nil {
		return
	}
	a.once.Do(func() {
		c := a.owner
		c.mu.Lock()
		defer c.mu.Unlock()
		c.used.Workers--
		c.used.MemoryBytes -= a.limits.MemoryBytes
		c.used.PIDs -= uint64(a.limits.PIDs)
	})
}

func (c *WorkerCapacity) Snapshot() WorkerCapacityUsage {
	if c == nil {
		return WorkerCapacityUsage{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.used
}
