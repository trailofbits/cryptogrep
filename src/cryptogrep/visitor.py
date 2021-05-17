import tree_sitter
import logger


class TreeSitterVisitor:
    def get_method_name(self, node: tree_sitter.Node) -> str:
        return "visit_" + str(node.type)

    def default_method(self, node: tree_sitter.Node, *args, **kwargs) -> bool:
        return True

    def visit(self, node: tree_sitter.Node, *args, **kwargs):
        if node.is_named:
            logger.debug(f"visiting {node.type} node")

        method_name = self.get_method_name(node)
        if hasattr(self, method_name):
            visit_children = getattr(self, method_name)(node, *args, **kwargs)
        else:
            visit_children = self.default_method(node, *args, **kwargs)

        if visit_children:
            for child in node.children:
                self.visit(child)
