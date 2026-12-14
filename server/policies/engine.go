package policies

import (
	"context"

	"github.com/meshery/schemas/models/v1beta1/pattern"
	"github.com/meshery/schemas/models/v1beta2/relationship"
)

// Logger is the minimal subset of meshkit/logger.Handler that the engine uses.
// Declared here so js/wasm builds don't transitively pull in gorm/logrus via
// the full Handler interface.
type Logger interface {
	Info(args ...any)
	Warnf(format string, args ...any)
}

// GoEngine is the native Go policy evaluation engine.
type GoEngine struct {
	policies []RelationshipPolicy
	log      Logger
}

// NewGoEngine creates a new Go policy engine with all built-in policies registered.
func NewGoEngine(log Logger) *GoEngine {
	return &GoEngine{
		log: log,
		policies: []RelationshipPolicy{
			&MatchLabelsPolicy{},
			&AliasPolicy{},
			&EdgeNonBindingPolicy{},
			&EdgeBindingPolicy{},
			&HierarchicalParentChildPolicy{},
			&HierarchicalWalletPolicy{},
		},
	}
}

// ConvertRelationships converts entity interfaces to typed relationship definitions.
func ConvertRelationships(registeredRelationships []interface{}) []*relationship.RelationshipDefinition {
	var rels []*relationship.RelationshipDefinition
	for _, r := range registeredRelationships {
		switch v := r.(type) {
		case *relationship.RelationshipDefinition:
			rels = append(rels, v)
		case relationship.RelationshipDefinition:
			rels = append(rels, &v)
		default:
			if bridged := bridgeRelationship(r); bridged != nil {
				rels = append(rels, bridged)
			}
		}
	}
	return rels
}

// EvaluateDesign evaluates a design file using the Go policy engine.
// It returns ctx.Err() if ctx is cancelled before or during evaluation.
func (e *GoEngine) EvaluateDesign(
	ctx context.Context,
	design pattern.PatternFile,
	registeredRelationships []*relationship.RelationshipDefinition,
) (pattern.EvaluationResponse, error) {
	if err := ctx.Err(); err != nil {
		return pattern.EvaluationResponse{}, err
	}

	var resp pattern.EvaluationResponse

	// Ensure ModelReference.Name is populated for all components.
	// Some designs from cloud only have Model.Name set, not ModelReference.Name.
	for _, comp := range design.Components {
		if comp.ModelReference.Name == "" && comp.Model != nil {
			comp.ModelReference.Name = comp.Model.Name
		}
	}

	modelsInDesign := getModelsInDesign(&design)
	relsInScope := filterRelationshipsInScope(registeredRelationships, modelsInDesign, &design)

	e.log.Info("models in design: ", len(modelsInDesign), ", registered rels: ", len(registeredRelationships), ", rels in scope: ", len(relsInScope))

	resultDesign, allActions, err := e.evaluate(ctx, &design, relsInScope)
	if err != nil {
		return pattern.EvaluationResponse{}, err
	}

	resp.Design = *resultDesign

	for _, action := range allActions {
		resp.Actions = append(resp.Actions, action.toPatternAction())
	}

	resp.Trace = buildTrace(allActions, &design, resultDesign)

	return resp, nil
}

// evaluate runs the full evaluation pipeline on a design.
func (e *GoEngine) evaluate(ctx context.Context, design *pattern.PatternFile, relsInScope []*relationship.RelationshipDefinition) (*pattern.PatternFile, []PolicyAction, error) {
	var allActions []PolicyAction

	// Phase 1: Validate existing relationships.
	for _, policy := range e.policies {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		validationActions := validateRelationshipsInDesign(design, policy)
		allActions = append(allActions, validationActions...)
	}

	designWithValidatedRels := applyActionsToDesign(design, allActions)

	// Phase 2: Identify new relationships.
	var identifyActions []PolicyAction
	for _, policy := range e.policies {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		actions := identifyRelationshipsInDesign(designWithValidatedRels, relsInScope, policy)
		identifyActions = append(identifyActions, actions...)
	}

	combinedActions := append(allActions, identifyActions...)
	designWithIdentified := applyActionsToDesign(design, combinedActions)

	// Phase 2.5: Identify inventory parents the design is missing. Mirrors
	// identify_additions.rego — without this the Go engine silently skips
	// auto-creating Namespaces for namespaced resources, diverging from the
	// Rego engine's behavior.
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	inventoryActions := identifyInventoryAdditions(designWithIdentified, relsInScope)
	if len(inventoryActions) > 0 {
		combinedActions = append(combinedActions, inventoryActions...)
		designWithIdentified = applyActionsToDesign(design, combinedActions)
	}

	// Phase 3: Generate and apply actions.
	var phaseActions []PolicyAction
	for _, policy := range e.policies {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		actions := generateActionsToApplyOnDesign(designWithIdentified, policy)
		phaseActions = append(phaseActions, actions...)
	}

	allActions = append(allActions, identifyActions...)
	allActions = append(allActions, inventoryActions...)
	allActions = append(allActions, phaseActions...)

	finalDesign := applyActionsToDesign(designWithIdentified, phaseActions)

	e.log.Info("evaluation complete: ", len(finalDesign.Relationships), " relationships, ", len(allActions), " actions")

	return finalDesign, allActions, nil
}

// buildTrace constructs a Trace from the actions produced during evaluation.
func buildTrace(actions []PolicyAction, originalDesign, finalDesign *pattern.PatternFile) pattern.Trace {
	var trace pattern.Trace
	updatedCompIDs := make(map[string]bool)
	updatedRelIDs := make(map[string]bool)

	for _, action := range actions {
		switch action.Op {
		case AddComponentOp:
			if action.Component != nil {
				trace.ComponentsAdded = append(trace.ComponentsAdded, *action.Component)
			}

		case DeleteComponentOp:
			comp := componentDeclarationByID(originalDesign, action.ID)
			if comp != nil {
				trace.ComponentsRemoved = append(trace.ComponentsRemoved, *comp)
			}

		case UpdateComponentOp, UpdateComponentConfigurationOp:
			if action.ID == "" || updatedCompIDs[action.ID] {
				continue
			}
			updatedCompIDs[action.ID] = true
			comp := componentDeclarationByID(finalDesign, action.ID)
			if comp != nil {
				trace.ComponentsUpdated = append(trace.ComponentsUpdated, *comp)
			}

		case AddRelationshipOp:
			if action.Relationship != nil {
				trace.RelationshipsAdded = append(trace.RelationshipsAdded, *action.Relationship)
			}

		case DeleteRelationshipOp:
			if action.Relationship != nil {
				trace.RelationshipsRemoved = append(trace.RelationshipsRemoved, *action.Relationship)
			} else {
				rel := findRelationshipByID(originalDesign, action.ID)
				if rel != nil {
					trace.RelationshipsRemoved = append(trace.RelationshipsRemoved, *rel)
				}
			}

		case UpdateRelationshipOp:
			if action.ID == "" || updatedRelIDs[action.ID] {
				continue
			}
			rel := findRelationshipByID(finalDesign, action.ID)
			if rel == nil {
				continue
			}
			updatedRelIDs[action.ID] = true
			trace.RelationshipsUpdated = append(trace.RelationshipsUpdated, *rel)
		}
	}
	return trace
}
