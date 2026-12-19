# E9 · When is a straight line a useful description?

R1.4 asks for coefficients, 95% intervals and R² where the observations justify a linear fit. This supplementary analysis examines the complete trial table. It was added during acquisition and is exploratory. The numerical screens below are analysis choices. They do not determine trial eligibility, retries, or whether the system met a capacity target.

## Reproduce

Run Python 3.10 or later in this directory after the [public replay](replay.py). Only the Python standard library is needed for this step. Replace `replayed` with the replay output directory. The destination must be new.

```sh
python3 -B test_trends.py -v
python3 -B trends.py replayed/analysis replayed/trends
```

[trends.py](trends.py) checks the configurations in `trials.csv` against [the roster](roster.py). It reconciles the accepted trial IDs, counts and numerical summaries against `stats.csv`. A technical retry can replace an excluded observation once. An evaluable trial cannot be replaced. The program writes the input digests and outstanding work to `coverage.json`. If any of the 48 planned slots or any input cell for these comparisons is incomplete, it returns code 2 with coverage only. Inconsistent records cause an error. A complete run returns code 0 even if no straight line passes the screen.

## Comparisons

Each row below concerns a single eight-vCPU worker A. Each level contains three physical trials. For every comparison, the responses are agent CPU in cores, mean reconciliation duration in ms and mean API calls per reconciliation. The additional responses address throughput and update propagation. Use the units below for the slope denominator. Changes in each predictor are on its original arithmetic scale.

| Series | Predictor and unit | Ordered conditions | Additional responses |
| --- | --- | --- | --- |
| population_110 | Requested Pods at maxPods 110 | P1, P10, P50, P100 | None |
| population_250 | Requested Pods at maxPods 250 | P100x, P150x, P200x | None |
| updates | Offered signed changes/s | U0, P50, U1, U10 | Changes requested and observed applied within the window/s |
| events | Offered opens/s | E1000, P50, E50000, E100000 | Successful opens/s, generated events/s, emitted events/s |
| rules | Explicit rules per policy | P50, R100, R1000 | None |

The two-worker Psplit comparison remains categorical. Changing the placement also changes total CPU capacity. The two values of maxPods are kept separate. P50 supplies the same three trials to four analyses. Their reuse creates dependence between results. The 19 screens do not constitute 19 independent experiments.

The x coordinate describes offered load, including the requested population when fewer Pods sustain activity. Keep observed active counts and failed calls beside the results. A generated event is a node-wide BPF count. An application attempt can fail, and the node may process other events. The observed update rate is a pilot receipt measure. It is sensitive to polling phase, overwritten generations and finite follow-up. At U10 a particular Pod is scheduled once every five seconds. A similar reconciliation period can align repeatedly with that schedule.

## Calculation and decision rule

Fit an intercept and slope by ordinary least squares to the individual trial summaries. All trials receive equal weight. For k distinct levels there are n = 3k observations. A Pod, a second, a report or an agent cycle never contributes an additional independent observation. The predicted mean at x is a + b x. The intercept a has the response unit and b has the response unit per unit of x. Except for updates, x = 0 lies outside the design. Avoid a physical interpretation of those intercepts.

At level i let mᵢ be its trial mean, ŷᵢ the predicted value and yᵢⱼ trial j. The residual sum of squares splits into two parts.

- Pure error is the sum of (yᵢⱼ − mᵢ)², with n − k degrees of freedom.
- Lack of fit is the sum of 3(mᵢ − ŷᵢ)², with k − 2 degrees of freedom.

Divide the lack-of-fit mean square by the pure-error mean square. Compare F with its nominal 95th percentile. The three-level comparison uses F(1,6), equivalent to the square of the 97.5th percentile of Student t with six degrees of freedom. The four-level comparison uses F(2,8), whose critical value is 4 × (0.05^(−1/4) − 1). R² uses the total variation across individual trials. A high R² can coexist with detectable curvature. Conversely, three repeats give the F test little power to detect moderate deviations.

Show a descriptive line only when all of the following hold.

1. The level means differ beyond floating-point roundoff.
2. The lack-of-fit statistic does not exceed its critical value. With no within-level variation F is undefined. Retain an exact arithmetic relation only when all level means lie on it to rounding precision.
3. No absolute departure of a level mean from the line exceeds 10% of the observed range of level means.
4. Trial-level R² is at least 0.90.

The last two screens require both a modest worst-level discrepancy and a large share of the observed trial variation explained. They are descriptive conventions. Passing them cannot establish a scaling law. For numerical stability, the implementation treats a maximum deviation up to 32 units in the last place of the largest absolute level mean as roundoff. No R² is assigned to a constant response.

The nominal two-sided 95% intervals use the residual mean square s² with n − 2 degrees of freedom, the same Student t table as [the main analysis](e9_stats.py), and Sxx summed over trials. The standard errors are s / √Sxx for b and s √(1/n + mean(x)²/Sxx) for a. The additional slope interval uses the three separate slopes formed by matching the frozen repetition numbers across levels, with two degrees of freedom. This sensitivity check can reveal unstable slopes across rounds. It introduces no extra observations. An exact grid produces algebraically collapsed intervals tagged `degenerate_zero_residual_variance`. Such intervals do not establish precision outside the measured grid.

## Reading the outputs

- `levels.csv` preserves the three values, their slot and attempt IDs, mean, standard deviation, departure from the line and level leverage. Leverage is summed over the three observations at each level. The values sum to two across levels. A value near one indicates that a single level largely determines one fitted direction, particularly on uneven grids.
- `diagnostics.csv` contains all 19 comparisons, including failed screens. It reports both variance components, their degrees of freedom, F and its threshold where applicable, the largest level departure, R² and a decision. A blank statistic is undefined.
- `coefficients.csv` contains only lines retained for descriptive use. Report both coefficients with intervals, R², the measured x range, the number of trials, and the corresponding level observations.

The nominal intervals and F reference assume independent trials, common residual variance and approximately normal errors. Three repetitions per level give limited evidence about these assumptions. Reusing the bench across time, grouping runs by configuration, and selecting lines after screening can affect the uncertainty. The intervals are conditional model summaries without multiplicity or selection adjustment. Use the individual trial observations for interpretation. Do not extrapolate beyond the measured levels, infer an asymptotic complexity, or treat a failed screen as evidence of saturation.
