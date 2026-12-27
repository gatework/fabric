package observation

import "time"

// RiskMaxAge is the maximum age of each observation used to close a
// current Fabric risk. Historical comparisons retain their original clocks.
const RiskMaxAge = 15 * time.Minute
